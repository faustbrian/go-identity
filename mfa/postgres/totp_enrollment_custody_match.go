package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// StageAbortedEnrollmentOutputErasure borrows a primary transaction to erase
// generated output from one known native TOTP enrollment with a definitive
// attached denial. It uses the service's original sealed-input owner, never
// the original session bearer. Install both kernel disposition phases first.
// The caller must set a deadline; the service's shorter maximum still applies.
// Callers commit only a Staged result and retry an uncertain commit with the
// identical original and admission. No pending state or MFA acknowledgement
// is changed, and the original sealed input and denied receipt stay intact.
func (s *TOTPEnrollmentService) StageAbortedEnrollmentOutputErasure(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeTOTPEnrollmentOutputSelection) (kernel.UserAnonymizeTOTPAbortedEnrollmentOutputStatus, error) {
	return withTOTPEnrollmentCustodyOwner(ctx, s, func(call context.Context, coordinator *kernel.Coordinator, owner *totpEnrollmentPhase) (kernel.UserAnonymizeTOTPAbortedEnrollmentOutputStatus, error) {
		return coordinator.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(call, tx, scope, original, selection, owner)
	})
}

// ListAbortedEnrollmentOutputCandidates discovers a bounded page of known
// attached denials for the original TOTP owner's configured namespace and the
// exact pending MFA admission. Start with an empty after; continue only from
// the returned NextAfter when More is true. That position is not an erasure
// candidate. Holds and errors return no entries or position.
//
// The caller must set a deadline. Use the borrowed primary transaction serially
// and close it before calling StageAbortedEnrollmentOutputErasure in a separate
// transaction. Discovery returns only positively attributed exact originals,
// not the request key or enrollment material. Ambiguous or incompatible
// custody withholds the page. Exhaustion neither clears pending/unattached
// enrollments nor acknowledges the MFA consumer.
func (s *TOTPEnrollmentService) ListAbortedEnrollmentOutputCandidates(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after identity.CommandID, limit int) (kernel.UserAnonymizeTOTPAbortedEnrollmentOutputCandidates, error) {
	return withTOTPEnrollmentCustodyOwner(ctx, s, func(call context.Context, coordinator *kernel.Coordinator, owner *totpEnrollmentPhase) (kernel.UserAnonymizeTOTPAbortedEnrollmentOutputCandidates, error) {
		return coordinator.ListUserAnonymizeTOTPAbortedEnrollmentOutputCandidates(call, tx, scope, selection, after, limit, owner)
	})
}

// ListUnattachedEnrollmentOutputCandidates discovers a bounded page of exact
// native TOTP originals with output retained before attachment, either pending
// or settled as audited noncommit. It uses the owner's configured namespace and
// exact pending MFA admission. Start with an empty after; limit is 1..16.
// Holds and errors disclose no originals or traversal position.
//
// The caller must set a deadline and use the borrowed primary transaction
// serially. Close it before calling RecoverUnattachedEnrollment and
// StageUnattachedEnrollmentOutputErasure in separate transactions. Candidates
// are hints, not settlement or erasure authority. Retry the current page while
// any original remains InProgress; retain NextAfter only after every reported
// original has settled and its erasure committed. Discovery neither renews
// leases nor exposes generated material, and never acknowledges MFA cleanup.
func (s *TOTPEnrollmentService) ListUnattachedEnrollmentOutputCandidates(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, selection kernel.UserAnonymizeConsumerSelection, after identity.CommandID, limit int) (kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputCandidates, error) {
	return withTOTPEnrollmentCustodyOwner(ctx, s, func(call context.Context, coordinator *kernel.Coordinator, owner *totpEnrollmentPhase) (kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputCandidates, error) {
		return coordinator.ListUserAnonymizeTOTPUnattachedEnrollmentOutputCandidates(call, tx, scope, selection, after, limit, owner)
	})
}

// RecoverUnattachedEnrollment reconciles a known original native TOTP
// enrollment interrupted after output retention and before attachment. Borrow
// a finite primary transaction with no previous locks. Live leases remain
// uncertain; after expiry only a positively authenticated original in the
// exact pending MFA cascade can stage audited noncommit. A hold does not
// disclose a receipt. Commit a staged noncommit or roll back on error.
// The original input and retained output stay intact; this does not restore
// enrollment, generate credentials, erase material or acknowledge MFA.
func (s *TOTPEnrollmentService) RecoverUnattachedEnrollment(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeConsumerSelection) (kernel.UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult, error) {
	return withTOTPEnrollmentCustodyOwner(ctx, s, func(call context.Context, coordinator *kernel.Coordinator, owner *totpEnrollmentPhase) (kernel.UserAnonymizeTOTPUnattachedEnrollmentRecoveryResult, error) {
		return coordinator.RecoverUserAnonymizeTOTPUnattachedEnrollment(call, tx, scope, original, selection, owner)
	})
}

// StageUnattachedEnrollmentOutputErasure borrows a finite primary transaction
// to erase retained generated output for one exact, audited native TOTP
// enrollment that settled without attachment. Install the native disposition
// history first. A hold leaves custody unchanged. A staged erasure becomes
// durable only at commit; retry an uncertain commit with the original scope
// and command ID. The sealed input, failure receipt and audit remain readable
// by their existing owners. No pending state or MFA acknowledgement changes.
func (s *TOTPEnrollmentService) StageUnattachedEnrollmentOutputErasure(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, original identity.CommandID, selection kernel.UserAnonymizeTOTPEnrollmentOutputSelection) (kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputStatus, error) {
	return withTOTPEnrollmentCustodyOwner(ctx, s, func(call context.Context, coordinator *kernel.Coordinator, owner *totpEnrollmentPhase) (kernel.UserAnonymizeTOTPUnattachedEnrollmentOutputStatus, error) {
		return coordinator.StageUserAnonymizeTOTPUnattachedEnrollmentOutputErasure(call, tx, scope, original, selection, owner)
	})
}

func withTOTPEnrollmentCustodyOwner[R any](ctx context.Context, service *TOTPEnrollmentService, run func(context.Context, *kernel.Coordinator, *totpEnrollmentPhase) (R, error)) (R, error) {
	var zero R
	if ctx == nil || service == nil || service.state == nil {
		return zero, invalidEnrollment()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return zero, err
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return zero, invalidEnrollment()
	}
	state := service.state()
	if state == nil || state.method != "totp" || state.crypto == nil || state.config.MaximumDuration <= 0 {
		return zero, invalidEnrollment()
	}
	bounded, cancel := context.WithTimeout(ctx, state.config.MaximumDuration)
	defer cancel()
	owner := &totpEnrollmentPhase{state: state}
	coordinator, _, err := state.coordinator(owner)
	if err != nil {
		return zero, enrollmentReadError(bounded)
	}
	return run(bounded, coordinator, owner)
}

// MatchTOTPEnrollmentCustody attributes a sealed native input to the original
// TOTP enrollment already identified by the command owner. It does not check
// current execution authority, reopen the primary proof, or read generated
// output. Expired execution may still have attributable historical custody.
func (p *totpEnrollmentPhase) MatchTOTPEnrollmentCustody(ctx context.Context, retained kernel.RequestKeyPreparationBinding, wire []byte, expected identity.CommandBinding) (bool, error) {
	if ctx == nil || p == nil || p.state == nil || p.state.method != "totp" || p.state.crypto == nil {
		return false, invalidEnrollment()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return false, err
	}
	config := p.state.config
	if config.Coordinator.AdmissionPolicy == nil || config.MaximumDuration <= 0 {
		return false, invalidEnrollment()
	}
	if expected.ValidateFor(enrollmentOperation()) != nil || expected.ActorKind != authorization.SubjectUser ||
		expected.ActorID != identity.ActorID(expected.UserID) || expected.CorrelationID != string(expected.CommandID) ||
		expected.PolicyID != config.PolicyID || expected.PolicyVersion != config.Coordinator.AdmissionPolicy.PolicyVersion ||
		expected.CommandID != retained.Admission.CommandID || expected.TenantID != retained.Scope.TenantID ||
		expected.ActorID != retained.Scope.ActorID || expected.ActorKind != retained.Scope.ActorKind {
		return false, identity.ForbiddenError{}
	}
	aad, err := p.inputAAD(retained)
	if err != nil {
		return false, err
	}
	bounded, cancel := context.WithTimeout(ctx, config.MaximumDuration)
	defer cancel()
	plain, err := p.open(bounded, aad, wire)
	if err != nil {
		return false, err
	}
	defer clear(plain)
	var input totpEnrollmentInput
	defer func() { clear(input.Primary) }()
	if err := decodeEnrollmentJSON(plain, &input); err != nil {
		return false, err
	}
	if err := identity.CallerCause(bounded); err != nil {
		return false, err
	}
	meta := input.Meta
	if input.Binding != expected || !p.state.validEnrollmentMethod(input.Schema, meta, input.OTP, nil) || len(input.Primary) == 0 ||
		meta.TenantID != expected.TenantID || meta.UserID != expected.UserID || meta.FactorID != expected.RecordID ||
		meta.AuthorityVersion == 0 || meta.AuthorityVersion == ^uint64(0) || meta.Profile != config.Profile ||
		meta.CreatedAt.IsZero() || meta.CreatedAt.Nanosecond()%1000 != 0 || !meta.ExpiresAt.Equal(meta.CreatedAt.Add(config.TTL)) {
		return false, identity.ForbiddenError{}
	}
	return true, nil
}
