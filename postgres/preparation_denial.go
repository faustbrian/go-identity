package postgres

import (
	"context"
	"errors"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// PreparationDeniedError is a definite risk refusal before the generation
// start marker: RetryAfter zero is a denial, and 1s..1h is a throttle that
// names the wait. An owner returns it from PrepareFeatureAdmission only when
// no external effect can have been committed for the consuming command.
//
// For an opted-in operation on the kernel's closed allowlist the coordinator
// journals it as the command's terminal NotCommitted result, with its failure
// audit, and returns it on the call and on every same-key replay; a replayed
// throttle names the wait still remaining. When journaling fails, or for any
// other operation, it is a plain ForbiddenError and the lease expires.
type PreparationDeniedError struct{ RetryAfter time.Duration }

func (PreparationDeniedError) Error() string { return "identity: preparation denied" }

// Unwrap classifies the refusal as a definite ForbiddenError.
func (PreparationDeniedError) Unwrap() error { return identity.ForbiddenError{} }

// Throttled reports whether the refusal names a wait.
func (e PreparationDeniedError) Throttled() bool { return e.RetryAfter > 0 }

// FeatureAdmissionDenialContributor opts an operation into journaling a
// PreparationDeniedError as its terminal result. Only operations on the
// kernel's closed allowlist (the identity.otp.send issued and suppressed
// operations, for a user or an anonymous flow, and the identity.magic-link
// request operations) can journal it; an owner's opt-in cannot extend it.
type FeatureAdmissionDenialContributor interface {
	JournalsDeniedPreparation(identity.FeatureOperation) bool
}

const maximumPreparationThrottle = time.Hour

// deniableOperation is the kernel's closed allowlist of operations whose
// pre-start risk refusal may be journaled. Each entry is an anonymous or
// self-service request whose admission has no consuming-command effect
// before the marker.
func deniableOperation(op identity.FeatureOperation) bool {
	return otpSendRequestOperation(op) || magicLinkRequestOperation(op)
}

// otpSendRequestOperations are the identity.otp.send issued and suppressed
// operations, for a user or an anonymous flow.
var otpSendRequestOperations = []identity.FeatureOperation{
	{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired},
	{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send-preauth", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow},
	{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send-suppressed", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted},
	{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send-preauth-suppressed", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow},
}

func otpSendRequestOperation(op identity.FeatureOperation) bool {
	return slices.Contains(otpSendRequestOperations, op)
}

func preparationDenialCode(c FeatureFailureCode) bool {
	return c == FeatureFailurePreparationDenied || c == FeatureFailurePreparationThrottled
}

func deniableRefusal(phase FeaturePreparationContributor, original identity.Command, err error) (PreparationDeniedError, bool) {
	var denied PreparationDeniedError
	owner, ok := phase.(FeatureAdmissionDenialContributor)
	spec, feature := commandFeature(original)
	if !ok || !feature || !deniableOperation(spec.Operation) || !errors.As(err, &denied) || !owner.JournalsDeniedPreparation(spec.Operation) {
		return PreparationDeniedError{}, false
	}
	if denied.RetryAfter < 0 || denied.RetryAfter > maximumPreparationThrottle || denied.RetryAfter > 0 && denied.RetryAfter < time.Second {
		return PreparationDeniedError{}, false
	}
	// Whole seconds, rounded up, so the journaled instant and the wire agree.
	denied.RetryAfter = (denied.RetryAfter + time.Second - 1) / time.Second * time.Second
	return denied, true
}

// preparationDenialError is the caller's error for a journaled pre-start
// refusal: a throttle names the wait remaining at now, at least one second.
func preparationDenialError(code FeatureFailureCode, retryAt, now time.Time) error {
	if code != FeatureFailurePreparationThrottled {
		return PreparationDeniedError{}
	}
	wait := retryAt.Sub(now)
	wait = (wait + time.Second - 1) / time.Second * time.Second
	return PreparationDeniedError{RetryAfter: min(max(wait, time.Second), maximumPreparationThrottle)}
}

// denyUnstartedPreparation journals this attempt's own unstarted lease as a
// terminal NotCommitted refusal: it freezes the declared plan, stages the
// declared failure audits and terminalizes under the journal fence, all in one
// transaction. Nothing reached generation, so no participant needs release.
func (c *Coordinator) denyUnstartedPreparation(ctx context.Context, q claimRequest, p *admittedKernelPlan, j journalReservation, owner [16]byte, denied PreparationDeniedError) (result identity.CommandResult, err error) {
	tx, err := c.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return result, readFailure(ctx, err)
	}
	defer func() {
		if e := tx.Rollback(ctx); e != nil && !errors.Is(e, pgx.ErrTxClosed) {
			result, err = identity.CommandResult{}, errors.Join(err, readFailure(ctx, e))
		}
	}()
	fence, err := beginJournal(ctx, tx, q, c.keys, j, owner)
	if err != nil {
		return result, err
	}
	if _, err := c.freezePlan(ctx, tx, p.binding, q, claimNew, p.snapshot()); err != nil {
		return result, err
	}
	w, err := newWork(ctx, tx, p.binding, q, fence)
	if err != nil {
		return result, err
	}
	defer invalidateWork(w)
	w.state.registry = c.registry.state
	w.state.execution = &domainExecution{coordinator: c, reservation: &reservationState{coordinator: c, request: q, plan: p, journal: j, owner: owner}, ctx: ctx}
	if err := p.bindWork(w); err != nil {
		return result, err
	}
	if err := configureKernelWork(ctx, w); err != nil {
		return result, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return result, err
	}
	records, err := featureMutationAudits(ctx, p, now, "denied")
	if err != nil {
		return result, err
	}
	for i, record := range records {
		if err := w.StageAudit(p.audits[i].EventIndex, record); err != nil {
			return result, err
		}
	}
	if err := c.persistAuditPhase(w); err != nil {
		return result, err
	}
	if w.state.rows != nil || w.usable() != nil {
		return result, invalidWork()
	}
	j.failureCode = FeatureFailurePreparationDenied
	if denied.Throttled() {
		j.failureCode, j.retryAt = FeatureFailurePreparationThrottled, now.Add(denied.RetryAfter).UTC().Truncate(time.Microsecond)
	}
	result = featureOutcome(p.binding, q.feature, identity.CommitOutcomeNotCommitted, 0)
	if err := c.terminalizeJournal(ctx, tx, q, j, owner, result, "denied"); err != nil {
		return identity.CommandResult{}, err
	}
	if err := c.commitPreparation(ctx, tx); err != nil {
		return identity.CommandResult{}, err
	}
	return result, nil
}

// journalFailureError is a terminal journal's finite failure error. A
// pre-start throttle reads database time in tx to name its remaining wait.
func journalFailureError(ctx context.Context, tx pgx.Tx, j journalReservation) error {
	if !preparationDenialCode(j.failureCode) {
		return featureFailureError(j.failureCode)
	}
	var now time.Time
	if j.failureCode == FeatureFailurePreparationThrottled {
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return readFailure(ctx, err)
		}
	}
	return preparationDenialError(j.failureCode, j.retryAt, now)
}
