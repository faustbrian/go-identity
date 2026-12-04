package reference

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

type auditInvestigationRecovery struct {
	failed, reconciled atomic.Uint64
	custodyUnconfirmed atomic.Bool
	worker             sync.Mutex
	close              sync.Once
}

// AuditInvestigationRecoveryStatus reports only bounded operational state.
// It contains no tenant, records, credentials, or authorization information.
type AuditInvestigationRecoveryStatus struct {
	PendingBatches         int
	ReconciliationRequired bool
	// CustodyUnconfirmed requires operator reconciliation. Emptying the spool
	// cannot account for an attempt that did not acknowledge local retention.
	CustodyUnconfirmed bool
}

func (g *auditInvestigation) needsRecovery() bool {
	return g != nil && (g.recovery.custodyUnconfirmed.Load() || g.recovery.failed.Load() != g.recovery.reconciled.Load())
}

func (g *auditInvestigation) signalRecovery(ctx context.Context, outcome audit.AppendOutcome) {
	if g.recovery.failed.Add(1)-1 != g.recovery.reconciled.Load() {
		return
	}
	// At most one opaque alert per unresolved episode. Even an unavailable
	// or panicking notification sink cannot clear the operational signal.
	defer func() { _ = recover() }()
	alert, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	_ = g.config.Alerter.Alert(alert, audit.DeliveryAlert{Outcome: outcome})
}

func (g *auditInvestigation) close() {
	if g != nil {
		g.recovery.close.Do(func() { _ = g.custody.Close() })
	}
}

// AuditInvestigationRecoveryStatus reads the spool without retrying any write.
func (w WorkerSet) AuditInvestigationRecoveryStatus(ctx context.Context) (AuditInvestigationRecoveryStatus, error) {
	work, done, err := w.state.enterFeature(ctx, false)
	if err != nil {
		return AuditInvestigationRecoveryStatus{}, err
	}
	defer done()
	g := w.state.features.auditInvestigation
	if g == nil {
		return AuditInvestigationRecoveryStatus{}, identity.UnavailableError{}
	}
	pending, err := g.custody.Pending(work)
	if err != nil {
		return AuditInvestigationRecoveryStatus{}, identity.UnavailableError{}
	}
	return AuditInvestigationRecoveryStatus{PendingBatches: pending, ReconciliationRequired: pending != 0 || g.needsRecovery(), CustodyUnconfirmed: g.recovery.custodyUnconfirmed.Load()}, nil
}

// ReconcileAuditInvestigation retries retained redacted events through their
// original append owner. It never authenticates an investigator, performs a
// read, renews authority or delivers a previously withheld projection.
func (w WorkerSet) ReconcileAuditInvestigation(ctx context.Context) error {
	work, done, err := w.state.enterFeature(ctx, false)
	if err != nil {
		return err
	}
	defer done()
	g := w.state.features.auditInvestigation
	if g == nil || !g.recovery.worker.TryLock() {
		return identity.UnavailableError{}
	}
	defer g.recovery.worker.Unlock()
	work, stop := context.WithTimeout(work, g.config.MaximumDuration)
	defer stop()
	observed := g.recovery.failed.Load()
	if err := g.custody.Reconcile(work); err != nil {
		return identity.UnavailableError{}
	}
	if pending, err := g.custody.Pending(work); err != nil || pending != 0 || work.Err() != nil {
		return identity.UnavailableError{}
	}
	// A distinct failed append racing with this bounded batch remains visible.
	g.recovery.reconciled.Store(observed)
	if g.recovery.custodyUnconfirmed.Load() {
		return identity.UnavailableError{}
	}
	return nil
}
