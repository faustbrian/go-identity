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
	if ctx == nil || s == nil || s.state == nil {
		return 0, invalidEnrollment()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, invalidEnrollment()
	}
	state := s.state()
	if state == nil || state.method != "totp" || state.crypto == nil || state.config.MaximumDuration <= 0 {
		return 0, invalidEnrollment()
	}
	bounded, cancel := context.WithTimeout(ctx, state.config.MaximumDuration)
	defer cancel()
	owner := &totpEnrollmentPhase{state: state}
	coordinator, _, err := state.coordinator(owner)
	if err != nil {
		return 0, enrollmentReadError(bounded)
	}
	return coordinator.StageUserAnonymizeTOTPAbortedEnrollmentOutputErasure(bounded, tx, scope, original, selection, owner)
}

// MatchTOTPEnrollmentCustody attributes a sealed native input to the original
// TOTP enrollment already identified by the command owner. It does not check
// current execution authority, reopen the primary proof, or read generated
// output. Expired execution may still have attributable historical custody.
func (p *totpEnrollmentPhase) MatchTOTPEnrollmentCustody(ctx context.Context, retained kernel.RequestKeyPreparationBinding, wire []byte, expected identity.CommandBinding) (bool, error) {
	if ctx == nil || p == nil || p.state == nil || p.state.method != "totp" || p.state.crypto == nil {
		return false, invalidEnrollment()
	}
	if err := ctx.Err(); err != nil {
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
	if err := bounded.Err(); err != nil {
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
