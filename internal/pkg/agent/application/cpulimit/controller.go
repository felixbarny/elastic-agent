// Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
// or more contributor license agreements. Licensed under the Elastic License 2.0;
// you may not use this file except in compliance with the Elastic License 2.0.

package cpulimit

import (
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sync"
	"time"

	"github.com/elastic/elastic-agent/pkg/core/logger"
	"github.com/elastic/elastic-agent/pkg/limits"
)

const (
	// retryMinDelay is short so that a failed check is retried soon and the cap is applied as early as the host allows.
	// The delay doubles after each failure in a row, up to retryMaxDelay.
	retryMinDelay = 5 * time.Second
	retryMaxDelay = time.Minute
	// recheckInterval is the time between checks while a cap is applied, so a quota changed outside the agent is
	// corrected.
	recheckInterval = time.Minute
	callTimeout     = 30 * time.Second
	// shutdownRemoveTimeout limits the removal of the agent quota when Run stops, so the agent stops quickly.
	shutdownRemoveTimeout = 5 * time.Second
)

// Controller keeps the CPU quota in the operating system in line with the latest requested CPU limit.
// It runs one backend call at a time. A Set that changes the value does not stop a running call: the call ends or
// times out, its result is dropped, and the next pass corrects the quota. A Set with the same value lets the running
// pass finish and runs one more check after it.
// While a cap is requested and the last check passed, it checks again every minute and corrects the quota if needed.
// Failures are retried after 5 seconds, and the delay doubles after each failure in a row, up to one minute.
// Every Set, and the start of a correction or a removal, publishes a snapshot, also when it is the same as the last one.
// At the end of a pass, a snapshot is published only when it changed.
// When the cap goes off, the controller removes the quota it owns, best effort: it first checks the quota and removes
// it only when it is still its own. When someone else changed the quota, the controller forgets it and changes
// nothing. A failed removal is retried like a failed check, until it works, the quota is not its own any more, or a new
// Set arrives. The first removal attempt shows StatePending, and a failed removal shows StateDegraded while it is
// retried. With the cap off and no owned quota, the controller does not read or change the quota, so a quota set by
// anyone else, or left by an earlier run, stays as it is.
// Known limit: an Apply that timed out can still take effect after a removal check found no quota and gave up. That
// quota then stays until a later run with the cap on finds it.
type Controller struct {
	log     *logger.Logger
	backend Backend
	wake    chan struct{}
	updates chan Snapshot
	ready   chan struct{}

	mu sync.Mutex
	// owned is true when this controller called Apply, or when a cap-on check found an agent quota that already
	// matched and kept it. A failed Apply counts too, because it may have written the quota, but an unsupported one
	// does not. The controller removes an owned quota when the cap goes off or when Run stops.
	// Only Run writes it, while holding mu, so Run may read it without mu.
	owned bool
	// ownedQuota is the owned quota as last seen by a check that found the requested cap in place. Each Apply makes it
	// unknown until a check after it passes, because the write may still take effect later. An unsupported Apply does
	// not change it. Only Run uses it.
	ownedQuota Quota

	req limits.CPULimit
	// gen grows when Set changes the value. A pass publishes its result only if gen did not change while it ran.
	gen uint64
	// changing is true while a requested cap is not checked yet or while a pass corrects the quota.
	changing    bool
	failed      bool
	unsupported bool
	reason      string
	err         error
	quota       Quota
	// cpus is the last logical CPU count, or 0 if it was never read.
	cpus        int
	readyClosed bool
	// retryDelay is the delay before the last retry, or 0 after a success or a change of the requested value.
	retryDelay time.Duration
	// loggedErr is the action and error text of the last failure logged at Warn level. It is empty after a success.
	loggedErr string
	// published is the last snapshot sent to updates.
	published Snapshot
}

// NewController returns a Controller that uses backend for all operating system calls.
func NewController(log *logger.Logger, backend Backend) *Controller {
	return &Controller{
		log:     log,
		backend: backend,
		wake:    make(chan struct{}, 1),
		updates: make(chan Snapshot, 1),
		ready:   make(chan struct{}),
	}
}

// Set records l as the latest accepted CPU limit. With the cap on, it starts a new check, also when l did not change.
// With the cap off, it stops the checks for an earlier cap and starts the removal of the quota this controller owns, if
// any. It returns without waiting for the check or the removal.
func (c *Controller) Set(l limits.CPULimit) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if l != c.req {
		c.gen++
		c.changing = l.Enabled() || c.owned
		// The old result belongs to the old value.
		c.failed, c.err, c.unsupported, c.reason = false, nil, false, ""
		c.retryDelay = 0
	}
	c.req = l
	if !l.Enabled() {
		if !c.owned {
			// With the cap off, the quota is shown only while an owned quota is being removed.
			c.quota = Quota{}
		}
		c.closeReadyLocked()
	}
	c.publishLocked()

	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Snapshot returns the current state of the CPU cap.
func (c *Controller) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshotLocked()
}

// Updates returns a channel that holds the newest Snapshot. A newer Snapshot replaces an unread one.
func (c *Controller) Updates() <-chan Snapshot {
	return c.updates
}

// Ready returns a channel that is closed the first time the cap is off, verified or unsupported.
// A Set with the cap off closes it at once.
// It stays closed after that.
func (c *Controller) Ready() <-chan struct{} {
	return c.ready
}

// Run reconciles the quota until ctx is done. While the cap is off, it only removes the quota this controller owns.
// Call Run only once.
// When ctx is done, Run removes the quota this controller still owns, so that none is left after the agent stops.
// This is best effort and takes at most 5 seconds. A failure is only logged. A crash cannot clean up, so the quota
// stays until a later run with the cap on finds it and keeps or corrects it. A run with the cap off never looks at it.
// Run always returns nil when it stops.
func (c *Controller) Run(ctx context.Context) error {
	defer c.removeOwnQuota()

	// timer starts the next retry or recheck. A Set replaces it with a pass at once.
	var timer *time.Timer
	var timerC <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-c.wake:
		case <-timerC:
		}
		if ctx.Err() != nil {
			return nil
		}
		if timer != nil {
			timer.Stop()
			timerC = nil
		}

		if wait := c.reconcile(ctx); wait > 0 {
			timer = time.NewTimer(wait)
			timerC = timer.C
		}
	}
}

type passResult struct {
	// cpus is the logical CPU count read in the pass, or 0.
	cpus int
	// quota comes from the last inspection of the pass. checked is false when no inspection ran.
	// A failed inspection leaves quota unknown.
	quota   Quota
	checked bool
	// err is an unexpected failure.
	err error
	// unsupported is set when enforcement is unavailable by design.
	unsupported *UnsupportedError
}

// setErr stores err as unsupported when it reports that, and as an unexpected failure otherwise.
func (r *passResult) setErr(err error) {
	if !errors.As(err, &r.unsupported) {
		r.err = err
	}
}

func isUnsupported(err error) bool {
	var unsupported *UnsupportedError
	return errors.As(err, &unsupported)
}

// reconcile runs one pass for the latest request: inspect, apply if needed, then verify.
// It returns the time to wait before the next pass, or 0 when only a Set starts the next pass.
func (c *Controller) reconcile(ctx context.Context) time.Duration {
	c.mu.Lock()
	req, gen := c.req, c.gen
	// Wakes sent before this point are covered by this pass, so they must not start another pass.
	select {
	case <-c.wake:
	default:
	}
	c.mu.Unlock()

	if !req.Enabled() {
		if !c.owned {
			// A stale pass may have dropped ownership without publishing, so the state is settled here without any
			// backend call.
			return c.finish(ctx, gen, passResult{})
		}
		return c.removeQuota(ctx, gen)
	}

	var res passResult
	n, err := c.logicalCPUs(ctx)
	if err != nil {
		res.setErr(err)
		return c.finish(ctx, gen, res)
	}
	res.cpus = n
	target := req.EffectiveCPUs(n)
	if !c.current(ctx, gen) {
		return 0
	}

	ins, err := c.inspect(ctx)
	res.checked = true
	if err != nil {
		res.setErr(err)
		return c.finish(ctx, gen, res)
	}
	res.quota = ins.Quota
	found := checkResult(ins, target, n)
	if found == nil {
		// The quota is kept even when a newer Set makes this pass stale, so it is owned here and not in finish.
		if ins.Owned {
			c.setOwned(true, ins.Quota)
		}
		return c.finish(ctx, gen, res)
	}
	if !c.startChange(ctx, gen) {
		return 0
	}

	timedOut, applyErr := c.apply(ctx, target)
	applyUnsupported := isUnsupported(applyErr)
	if !applyUnsupported {
		c.setOwned(true, Quota{})
	}
	if !c.current(ctx, gen) {
		return 0
	}

	ins, err = c.inspect(ctx)
	res.quota = ins.Quota
	switch {
	case applyUnsupported:
		res.setErr(applyErr)
	case isUnsupported(err):
		// Enforcement is unavailable by design, so a failed Apply is not worth a retry.
		res.setErr(err)
	case err != nil && applyErr == nil:
		res.err = err
	case err != nil:
		res.err = errors.Join(applyErr, err)
	default:
		checkErr := checkResult(ins, target, n)
		if checkErr == nil {
			// The write may have landed despite an Apply error, so the verified quota is the one to remove on exit.
			c.setOwned(true, ins.Quota)
		}
		switch {
		case applyErr != nil && !timedOut:
			res.err = applyErr
		case checkErr != nil:
			res.err = errors.Join(applyErr, checkErr)
		default:
			// After a timeout only the inspection decides: the quota may be right despite the error.
			if applyErr != nil {
				c.log.Warnw("The CPU quota is as expected although the change failed", "error.message", applyErr.Error())
			}
			c.log.Infow("Set the CPU quota to match the requested CPU limit", "found", found.Error())
		}
	}
	return c.finish(ctx, gen, res)
}

// removeQuota runs one pass with the cap off. It removes the owned quota when a check shows that it is still the
// controller's own. Otherwise it forgets the quota and changes nothing.
// It returns the time to wait before the next pass, or 0 when only a Set starts the next pass.
func (c *Controller) removeQuota(ctx context.Context, gen uint64) time.Duration {
	var res passResult
	ins, err := c.inspect(ctx)
	res.checked, res.quota = true, ins.Quota
	switch {
	case isUnsupported(err):
		// Enforcement is unavailable by design, so the controller cannot remove the quota now or later.
		c.setOwned(false, Quota{})
	case err != nil:
		res.err = err
	case !c.isOwnQuota(ins):
		if ins.Quota.Kind == QuotaNone {
			c.log.Info("There is no CPU quota to remove")
		} else {
			c.log.Info("The CPU quota is not the one the agent set, so it is not removed")
		}
		c.setOwned(false, Quota{})
	default:
		if !c.startChange(ctx, gen) {
			return 0
		}
		err := c.remove(ctx)
		switch {
		case err == nil:
			c.log.Info("Removed the CPU quota because the CPU limit is off")
			c.setOwned(false, Quota{})
		case isUnsupported(err):
			c.setOwned(false, Quota{})
		default:
			res.err = err
		}
	}
	return c.finish(ctx, gen, res)
}

// apply calls Backend.Apply with a deadline. timedOut is true when Apply failed because a deadline passed.
func (c *Controller) apply(ctx context.Context, cpus float64) (timedOut bool, err error) {
	callCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	if err := c.backend.Apply(callCtx, cpus); err != nil {
		// Apply can return the deadline error before callCtx reports it.
		timedOut = ctx.Err() == nil &&
			(errors.Is(err, context.DeadlineExceeded) || errors.Is(callCtx.Err(), context.DeadlineExceeded))
		return timedOut, fmt.Errorf("failed to change the CPU quota: %w", err)
	}
	return false, nil
}

func (c *Controller) logicalCPUs(ctx context.Context) (int, error) {
	callCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	n, err := c.backend.LogicalCPUs(callCtx)
	if err != nil {
		return 0, fmt.Errorf("failed to read the logical CPU count: %w", err)
	}
	if n < 1 {
		return 0, fmt.Errorf("invalid logical CPU count %d", n)
	}
	return n, nil
}

func (c *Controller) remove(ctx context.Context) error {
	callCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	if err := c.backend.Remove(callCtx); err != nil {
		return fmt.Errorf("failed to remove the CPU quota: %w", err)
	}
	return nil
}

func (c *Controller) inspect(ctx context.Context) (Inspection, error) {
	callCtx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	ins, err := c.backend.Inspect(callCtx)
	if err != nil {
		return Inspection{}, fmt.Errorf("failed to inspect the CPU quota: %w", err)
	}
	if ins.Unenforced {
		ins.Quota = Quota{}
	}
	// Consumers of the snapshot may encode it as JSON, which fails on NaN and Inf, so such a quota is a failed read.
	if ins.Quota.Kind == QuotaSet && (math.IsNaN(ins.Quota.CPUs) || math.IsInf(ins.Quota.CPUs, 0)) {
		return Inspection{}, fmt.Errorf("invalid CPU quota %v", ins.Quota.CPUs)
	}
	return ins, nil
}

// checkResult returns nil when ins shows a quota of target CPUs.
func checkResult(ins Inspection, target float64, logicalCPUs int) error {
	if ins.Unenforced {
		return errors.New("the agent CPU quota is not enforced")
	}
	if ins.Quota.Kind != QuotaSet {
		return fmt.Errorf("no CPU quota is set, expected %.2f CPUs", target)
	}
	if !quotaMatches(ins.Quota.CPUs, target, logicalCPUs) {
		return fmt.Errorf("the CPU quota is %.2f CPUs, expected %.2f CPUs", ins.Quota.CPUs, target)
	}
	return nil
}

// quotaMatches reports whether a quota of cpus CPUs is within the rounding tolerance of target CPUs.
func quotaMatches(cpus, target float64, logicalCPUs int) bool {
	// The tolerance covers how an operating system rounds a stored quota: 1% of one CPU, or 1/10000 of the host when
	// that is larger. It is inclusive, with a small margin for float rounding.
	// The check is written so that anything not within the tolerance, including an invalid number, is a mismatch.
	return math.Abs(cpus-target) <= max(0.01, float64(logicalCPUs)/10000)+1e-9
}

// sameQuota reports whether a and b are the same quota. Both are read from the backend, so only a float rounding
// difference is allowed. Any other change may come from an admin.
func sameQuota(a, b Quota) bool {
	return a.Kind == QuotaSet && b.Kind == QuotaSet && math.Abs(a.CPUs-b.CPUs) <= 1e-6
}

func (c *Controller) current(ctx context.Context, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return ctx.Err() == nil && gen == c.gen
}

// startChange marks the change of the quota as running and publishes it. It returns false when the pass is stale.
// A stale pass leaves the flags to the next pass, which sets them again or clears them in finish.
func (c *Controller) startChange(ctx context.Context, gen uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil || gen != c.gen {
		return false
	}
	c.changing = true
	c.publishLocked()
	return true
}

// setOwned records whether the controller owns the quota and the verified owned quota. Only Run calls it.
func (c *Controller) setOwned(owned bool, q Quota) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.owned, c.ownedQuota = owned, q
}

// isOwnQuota reports whether ins shows the quota this controller owns, so that Remove may clear it.
// The backend tells only that an agent quota is set, not who set it. An admin may set a quota in the same place, and
// the backend reports it as owned too. So the quota counts as the controller's own only when it is owned and one of
// these is true:
//   - it is the same as the last verified quota, with only a float rounding difference;
//   - the controller has no verified quota, for example after a failed Apply;
//   - it is not enforced. This happens when a reload is not finished, or when the agent quota is in place but the
//     kernel uses a different value. The backend then reports no value, so no value is compared, and Remove clears the
//     agent quota.
func (c *Controller) isOwnQuota(ins Inspection) bool {
	if !c.owned || !ins.Owned {
		return false
	}
	return ins.Unenforced || c.ownedQuota.Kind == QuotaUnknown || sameQuota(ins.Quota, c.ownedQuota)
}

// removeOwnQuota removes the quota this controller still owns, when a check shows that it is still its own.
// It runs when Run stops, so ctx of Run is already done.
func (c *Controller) removeOwnQuota() {
	if !c.owned {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), shutdownRemoveTimeout)
	defer cancel()
	ins, err := c.inspect(ctx)
	if err != nil {
		if !isUnsupported(err) {
			c.log.Warnw("Failed to check the CPU quota when stopping, the quota is not removed", "error.message", err.Error())
		}
		return
	}
	if !c.isOwnQuota(ins) {
		return
	}
	if err := c.remove(ctx); err != nil && !isUnsupported(err) {
		c.log.Warnw("Failed to remove the CPU quota when stopping", "error.message", err.Error())
	}
}

// finish stores res if the pass is still current and publishes the snapshot if it changed.
// It returns the time to wait before the next pass, or 0 when only a Set starts the next pass.
func (c *Controller) finish(ctx context.Context, gen uint64, res passResult) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() != nil || gen != c.gen {
		return 0
	}

	if res.cpus > 0 {
		c.cpus = res.cpus
	}
	if res.checked {
		c.quota = res.quota
	}
	if !c.req.Enabled() && !c.owned {
		// With the cap off, the quota is shown only while an owned quota is being removed.
		c.quota = Quota{}
	}
	c.changing = false

	switch {
	case res.unsupported != nil:
		if !c.unsupported || c.reason != res.unsupported.Reason {
			c.log.Infow("CPU limit enforcement is not supported on this host", "reason", res.unsupported.Reason)
		}
		c.failed, c.unsupported, c.err, c.reason = false, true, nil, res.unsupported.Reason
	case res.err != nil:
		c.failed, c.err = true, res.err
		action := "Failed to enforce the CPU limit"
		if !c.req.Enabled() {
			action = "Failed to remove the CPU quota"
		}
		msg := res.err.Error()
		if logged := action + ": " + msg; logged != c.loggedErr {
			c.loggedErr = logged
			c.log.Warnw(action+", will retry", "error.message", msg)
		} else {
			c.log.Debugw(action+" again, will retry", "error.message", msg)
		}
	default:
		// With the cap off, removeQuota logs how the removal ended.
		if c.failed && c.req.Enabled() {
			c.log.Info("CPU limit enforcement recovered")
		}
		c.failed, c.unsupported, c.err, c.reason = false, false, nil, ""
	}
	if !c.failed {
		c.closeReadyLocked()
		c.retryDelay, c.loggedErr = 0, ""
	}
	if !reflect.DeepEqual(c.published, c.snapshotLocked()) {
		c.publishLocked()
	}

	switch {
	case c.failed:
		c.retryDelay = min(max(2*c.retryDelay, retryMinDelay), retryMaxDelay)
		return c.retryDelay
	case c.req.Enabled() && !c.unsupported:
		return recheckInterval
	default:
		return 0
	}
}

func (c *Controller) closeReadyLocked() {
	if !c.readyClosed {
		c.readyClosed = true
		close(c.ready)
	}
}

func (c *Controller) publishLocked() {
	s := c.snapshotLocked()
	c.published = s
	select {
	case <-c.updates:
	default:
	}
	c.updates <- s
}

func (c *Controller) snapshotLocked() Snapshot {
	s := Snapshot{
		State: DeriveState(StateInput{
			CapRequested: c.req.Enabled(),
			Removing:     !c.req.Enabled() && c.owned,
			Failed:       c.failed,
			Changing:     c.changing,
			Unsupported:  c.unsupported,
		}),
		Configured:  c.req,
		ActiveQuota: c.quota,
		Err:         c.err,
	}
	if c.cpus > 0 {
		s.EffectiveCPUs = c.req.EffectiveCPUs(c.cpus)
	}
	if s.State == StateUnsupported {
		s.Reason = c.reason
	}
	return s
}
