package engine

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/tanvir-glide/drift-guard/internal/audit"
	"github.com/tanvir-glide/drift-guard/internal/config"
)

// Reconciler checks resources against their desired state. It is
// level-triggered: every run compares current to desired state and never
// asks what changed. All checks happen on one worker goroutine, so a
// resource is never checked concurrently with itself.
//
// What happens on drift is decided by the resource's mode:
//
//	dry-run  log what would be reverted, touch nothing
//	alert    log, leave the fix to the operator (default)
//	enforce  log and revert, through the safety layer
type Reconciler struct {
	logger    *slog.Logger
	resources map[string]Resource
	order     []string
	modes     map[string]string
	interval  time.Duration
	safety    *Safety
	auditLog  *audit.Log

	mu      sync.Mutex
	pending map[string]struct{}
	queue   chan string
}

// Options configures a Reconciler. Zero fields keep the safe default
type Options struct {
	// Modes maps resource ID to its effective mode (config.EffectiveMode).
	// A resource missing from the map runs in alert mode
	Modes map[string]string

	// Interval is the periodic full scan. It covers state inotify cannot
	// see (ports, firewall) and missed events. Zero disables it
	Interval time.Duration

	// Safety gates every revert. Nil means reverts are never rate-limited,
	// so it should only be nil in tests
	Safety *Safety

	// AuditLog receives one entry per decision. Nil disables auditing
	AuditLog *audit.Log
}

// NewReconciler returns a Reconciler over the given resources
func NewReconciler(logger *slog.Logger, resources []Resource, opts Options) *Reconciler {
	r := &Reconciler{
		logger:    logger,
		resources: make(map[string]Resource, len(resources)),
		modes:     opts.Modes,
		interval:  opts.Interval,
		safety:    opts.Safety,
		auditLog:  opts.AuditLog,
		pending:   make(map[string]struct{}, len(resources)),
		// pending de-duplicates IDs, so at most len(resources) are queued
		// and Enqueue never blocks
		queue: make(chan string, len(resources)),
	}

	for _, res := range resources {
		r.resources[res.ID()] = res
		r.order = append(r.order, res.ID())
	}

	return r
}

// Enqueue schedules a check of the resource. An ID that is already waiting
// or unknown is ignored. Safe for concurrent use
func (r *Reconciler) Enqueue(id string) {
	if _, ok := r.resources[id]; !ok {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	if _, waiting := r.pending[id]; waiting {
		return
	}

	r.pending[id] = struct{}{}
	r.queue <- id
}

// EnqueueAll schedules a check of every resource
func (r *Reconciler) EnqueueAll() {
	for _, id := range r.order {
		r.Enqueue(id)
	}
}

// Run checks queued resources one at a time until ctx is cancelled,
// rescanning everything every Interval if one is set
func (r *Reconciler) Run(ctx context.Context) {
	var tick <-chan time.Time

	if r.interval > 0 {
		ticker := time.NewTicker(r.interval)
		defer ticker.Stop()

		tick = ticker.C
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			r.logger.Debug("periodic scan")
			r.EnqueueAll()
		case id := <-r.queue:
			// Clear before checking so a change during the check
			// schedules another pass
			r.mu.Lock()
			delete(r.pending, id)
			r.mu.Unlock()

			r.reconcile(r.resources[id])
		}
	}
}

// mode returns the resource's effective mode, alert when unmapped
func (r *Reconciler) mode(id string) string {
	if m, ok := r.modes[id]; ok && m != "" {
		return m
	}

	return config.DefaultMode
}

// record writes one audit entry, dropping the error: the audit log must
// never stop reconciliation, and Open already surfaced setup failures
func (r *Reconciler) record(e audit.Entry) {
	if r.auditLog == nil {
		return
	}

	if _, err := r.auditLog.Record(e); err != nil {
		r.logger.Error("audit write failed", "error", err)
	}
}

func (r *Reconciler) reconcile(res Resource) {
	log := r.logger.With("resource", res.ID(), "type", res.Type())

	drift, err := res.Check()
	if err != nil {
		log.Error("check failed", "error", err)

		return
	}

	if !drift.Drifted() {
		log.Debug("no drift")

		return
	}

	// The reconciler observes the drift here; resources stay clock-free
	drift.Timestamp = time.Now()

	mode := r.mode(res.ID())
	log = log.With("mode", mode)

	switch mode {
	case config.ModeDryRun:
		log.Warn("drift detected (dry-run, would revert)",
			"severity", drift.Severity,
			"current", drift.Current,
			"desired", drift.Desired,
		)

		r.record(audit.Entry{
			Resource: res.ID(), Type: res.Type(), Mode: mode,
			Severity: drift.Severity, Action: audit.ActionDryRun,
			Current: drift.Current, Desired: drift.Desired,
		})

	case config.ModeEnforce:
		r.enforce(log, res, drift, mode)

	default: // alert
		log.Warn("drift detected",
			"severity", drift.Severity,
			"current", drift.Current,
			"desired", drift.Desired,
		)

		r.record(audit.Entry{
			Resource: res.ID(), Type: res.Type(), Mode: mode,
			Severity: drift.Severity, Action: audit.ActionAlerted,
			Current: drift.Current, Desired: drift.Desired,
		})
	}
}

// enforce reverts drift through the safety layer, auditing before and
// after so a crash mid-revert leaves evidence
func (r *Reconciler) enforce(log *slog.Logger, res Resource, drift Drift, mode string) {
	entry := audit.Entry{
		Resource: res.ID(), Type: res.Type(), Mode: mode,
		Severity: drift.Severity,
		Current:  drift.Current, Desired: drift.Desired,
	}

	if r.safety != nil {
		if d := r.safety.Decide(res.ID()); !d.Allowed {
			log.Error("drift detected, revert REFUSED",
				"reason", d.Reason,
				"severity", drift.Severity,
			)

			entry.Action = audit.ActionRefused
			entry.Detail = d.Reason
			r.record(entry)

			return
		}
	}

	entry.Action = audit.ActionRevertStarted
	entry.Detail = "before revert"
	r.record(entry)

	if err := res.Revert(); err != nil {
		log.Error("revert failed", "error", err)

		entry.Action = audit.ActionRevertFailed
		entry.Detail = err.Error()
		r.record(entry)

		return
	}

	if r.safety != nil {
		r.safety.RecordRevert(res.ID())
	}

	log.Info("drift detected, reverted",
		"severity", drift.Severity,
		"current", drift.Current,
		"desired", drift.Desired,
	)

	entry.Action = audit.ActionReverted
	entry.Detail = "after revert"
	r.record(entry)
}
