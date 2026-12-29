package postgres

import (
	"bytes"
	"context"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// FeatureGenerationRefusalContributor lets a registered preparation owner end
// a started generation with a definite refusal it learned only while
// generating, such as a breached password found by screening. Generation still
// returns bounded encrypted output; Restore authenticates that output against
// the original command and generation outside Work and returns the refusal's
// code, or zero for ordinary output. It must not perform IO, renew authority
// or generate. Only an (operation, code) pair on the kernel's closed
// generation-refusal allowlist is journaled: the coordinator then stages the
// denial audit, releases the original reserved capability generation and
// terminalizes the started lease NotCommitted with the code, so the call and
// every same-key replay return TypedFeatureFailureError. An owner's opt-in
// cannot extend the allowlist, and generation must have committed no external
// domain effect before refusing.
type FeatureGenerationRefusalContributor interface {
	FeaturePreparationContributor
	RestoreFeatureGenerationRefusal(context.Context, identity.Command, uint64, []byte) (FeatureFailureCode, error)
}

// generationRefusalCode reports the codes only a generation refusal journals.
func generationRefusalCode(c FeatureFailureCode) bool {
	return c == FeatureFailurePasswordBreached
}

// generationRefusalAllowed is the kernel's closed generation-refusal
// allowlist: a breached password refuses the password-creating signup and the
// password, phone and email-OTP reset completions. Each entry screens its new
// password during generation, before any domain effect.
func generationRefusalAllowed(op identity.FeatureOperation, code FeatureFailureCode) bool {
	return code == FeatureFailurePasswordBreached && (passwordRegistrationOperation(op) || credentialResetSelected(op))
}

// finishGenerationRefusal journals an allowlisted owner's generation refusal
// as the key's terminal result. handled is false for ordinary output and for
// owners that do not opt in; any uncertainty is an unknown outcome, never a
// refusal, and repeats no external work.
func (c *Coordinator) finishGenerationRefusal(ctx context.Context, original identity.Command, q claimRequest, plan *admittedKernelPlan, journal journalReservation, owner [16]byte, participant FeaturePreparationContributor, wire []byte) (result identity.CommandResult, handled bool, err error) {
	refusalOwner, ok := participant.(FeatureGenerationRefusalContributor)
	if !ok || q.feature == nil {
		return identity.CommandResult{}, false, nil
	}
	binding := plan.binding
	unknown := func() (identity.CommandResult, bool, error) {
		return featureOutcome(binding, q.feature, identity.CommitOutcomeUnknown, 0), true, identity.UnknownCommitError{CommandID: binding.CommandID}
	}
	code, restoreErr := refusalOwner.RestoreFeatureGenerationRefusal(ctx, original, journal.generation, bytes.Clone(wire))
	if restoreErr != nil || ctx.Err() != nil {
		return unknown()
	}
	if code == 0 {
		// Ordinary output continues exactly as for owners that do not opt in.
		return identity.CommandResult{}, false, nil
	}
	if plan.feature == nil || plan.feature.Operation != *q.feature || !generationRefusalAllowed(*q.feature, code) {
		return unknown()
	}
	entry, err := c.registry.selectFeatureOperation(*plan.feature)
	if err != nil || !sameParticipant(entry.contributor, participant) {
		return unknown()
	}
	tx, err := c.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return unknown()
	}
	defer func() {
		// Roll back even after caller cancellation. A committed refusal has
		// closed tx; any other rollback failure leaves the outcome unknown
		// rather than a refusal.
		//glippy:ignore context/no-background -- roll back the owned refusal transaction even after caller cancellation.
		cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		if rollbackErr := tx.Rollback(cleanup); rollbackErr != nil && !errors.Is(rollbackErr, pgx.ErrTxClosed) {
			result, handled, err = unknown()
		}
	}()
	fence, err := beginJournal(ctx, tx, q, c.keys, journal, owner)
	if err != nil {
		return unknown()
	}
	// Verify the exact started generation with no final attachment, in the
	// same transaction as the terminal: a separate checkpoint could strand a
	// known refusal after the original capability expires.
	if err := retainJournalPreparation(ctx, tx, q, journal, owner, wire); err != nil {
		return unknown()
	}
	// Freeze the admitted declaration as the command plan, as a pre-start
	// denial does: generation never attached, so command_plan is still empty
	// on every schema, with or without the preparation-counter history.
	plan, err = c.freezePlan(ctx, tx, plan.binding, q, claimNew, plan.snapshot())
	if err != nil {
		return unknown()
	}
	w, err := newWork(ctx, tx, binding, q, fence)
	if err != nil {
		return unknown()
	}
	defer invalidateWork(w)
	w.state.registry = c.registry.state
	w.state.execution = &domainExecution{coordinator: c, reservation: &reservationState{coordinator: c, request: q, plan: plan, journal: journal, owner: owner}, ctx: ctx}
	if err := plan.bindWork(w); err != nil {
		return unknown()
	}
	if err := configureKernelWork(ctx, w); err != nil {
		return unknown()
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return unknown()
	}
	records, err := featureMutationAudits(ctx, plan, now, "denied")
	if err != nil {
		return unknown()
	}
	for i, record := range records {
		if err := w.StageAudit(plan.audits[i].EventIndex, record); err != nil {
			return unknown()
		}
	}
	if err := c.persistAuditPhase(w); err != nil {
		return unknown()
	}
	// No final attachment under these locks means no domain Begin could have
	// run. Release only the original reserved generation, never a fresh grant.
	if err := c.releaseCapabilityAfterRollback(ctx, w, plan, journal); err != nil {
		return unknown()
	}
	if w.usable() != nil || w.state.rows != nil {
		return unknown()
	}
	journal.failureCode = code
	result = featureOutcome(binding, q.feature, identity.CommitOutcomeNotCommitted, 0)
	if err := c.terminalizeJournal(w.state.ctx, tx, q, journal, owner, result, "denied"); err != nil {
		return unknown()
	}
	if err := c.commitPreparation(w.state.ctx, tx); err != nil {
		return unknown()
	}
	return result, true, TypedFeatureFailureError{Code: code}
}
