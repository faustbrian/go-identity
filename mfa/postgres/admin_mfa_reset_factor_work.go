package mfapostgres

import (
	"context"
	"encoding/base64"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// StageAdminMFAResetFactorWork applies the selected native factor reset only
// after its independently authenticated approval is reserved to this exact
// Work. The coordinator must already hold the actor, policy, account and
// affected-session fences, and confirm the configured recovery policy allows
// this reset. It commits nothing; the same Work must still stage its session,
// cascade, protected audit and journal outcomes. Propagate every error.
func StageAdminMFAResetFactorWork(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, approval AdminMFAResetApprovalObservation) (identity.FeatureReceipt, error) {
	return StageAdminMFAResetFactorWorkSelected(ctx, w, owner, command, approval, FactorProfiles{})
}

// StageAdminMFAResetFactorWorkSelected is StageAdminMFAResetFactorWork with
// the consumer's installed FactorProfiles. With SecurityKeys selected, a
// native-all reset also erases pending security-key enrollments instead of
// denying on their immutable references. Pass the same profiles to every owner.
func StageAdminMFAResetFactorWorkSelected(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, approval AdminMFAResetApprovalObservation, profiles FactorProfiles) (identity.FeatureReceipt, error) {
	receipt, _, err := stageAdminMFAResetFactorWork(ctx, w, owner, command, approval, profiles, nil)
	return receipt, err
}

// AdminMFAResetSecurityKeyRemovals is the protocol custody of the security keys
// one reset Work revoked. The reset owner must call Check from its registered
// final precommit with the same Work, owner and command; it grants nothing else.
type AdminMFAResetSecurityKeyRemovals struct {
	removals []*webauthnpg.SecurityKeyAdminRemoval
}

// Check repeats each revoked credential's terminal successor and effect.
func (r AdminMFAResetSecurityKeyRemovals) Check(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command) error {
	if ctx == nil {
		return invalidAuthority()
	}
	for _, removal := range r.removals {
		if err := removal.Check(ctx, w, owner, command); err != nil {
			return err
		}
	}
	return identity.CallerCause(ctx)
}

// StageAdminMFAResetFactorWorkWithSecurityKeys is StageAdminMFAResetFactorWork
// for consumers that installed security keys (FactorProfiles.SecurityKeys is
// required). Confirmed security-key factors in scope are erased, counted out of
// the active factors and their protocol credentials revoked through the
// WebAuthn store in the same Work; the returned custody must be checked in the
// reset owner's final precommit. Propagate every error.
func StageAdminMFAResetFactorWorkWithSecurityKeys(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, approval AdminMFAResetApprovalObservation, profiles FactorProfiles, keys *webauthnpg.Store) (identity.FeatureReceipt, AdminMFAResetSecurityKeyRemovals, error) {
	if keys == nil || !profiles.SecurityKeys {
		return identity.FeatureReceipt{}, AdminMFAResetSecurityKeyRemovals{}, invalidAuthority()
	}
	return stageAdminMFAResetFactorWork(ctx, w, owner, command, approval, profiles, keys)
}

func stageAdminMFAResetFactorWork(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, approval AdminMFAResetApprovalObservation, profiles FactorProfiles, keys *webauthnpg.Store) (identity.FeatureReceipt, AdminMFAResetSecurityKeyRemovals, error) {
	var none AdminMFAResetSecurityKeyRemovals
	var zero identity.FeatureReceipt
	if ctx == nil || approval.state == nil || approval.state.reset != command {
		return zero, none, invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, none, err
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil || registration.Operation != adminMFAResetOperation() ||
		!adminMFAResetActorTOTPScopeMatches(command, binding, registration, life, identity.UserID(binding.ActorID)) {
		return zero, none, invalidAuthority()
	}
	if err := approval.validate(command, binding, registration, life); err != nil {
		return zero, none, err
	}
	if err := approval.requireOriginalWork(w, owner); err != nil {
		return zero, none, err
	}
	original := approval.state.original
	want := original.intent.Spec()
	if want.TenantID != binding.TenantID || want.UserID != binding.UserID || want.AdministratorID != binding.ActorID ||
		want.ExpectedAuthorityVersion != life.BeforeVersion || original.policyID != binding.PolicyID || original.policyVersion != binding.PolicyVersion {
		return zero, none, invalidAuthority()
	}
	reserved, err := lockOriginalAdminMFAResetApproval(ctx, adminMFAResetApprovalStore{sql: completionTOTPStore(w)}, original)
	if err != nil {
		return zero, none, err
	}
	if len(reserved) != 16 || base64.RawURLEncoding.EncodeToString(reserved) != string(binding.CommandID) {
		return zero, none, identity.ForbiddenError{}
	}
	store := adminMFAResetFactorEffectStore{
		query: func(ctx context.Context, query string, args ...any) (adminMFAResetEffectRows, error) {
			return w.Query(ctx, query, args...)
		},
		exec: w.Exec,
	}
	effect, err := lockAdminMFAResetFactorEffectKeys(ctx, store, binding, original.intent, profiles, keys != nil)
	if err != nil {
		return zero, none, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, none, err
	}
	if !adminMFAResetFactorApprovalValidAt(now, original) {
		return zero, none, identity.ForbiddenError{}
	}
	if err := stageAdminMFAResetFactorEffect(ctx, store, effect); err != nil {
		return zero, none, err
	}
	removals, err := revokeAdminMFAResetSecurityKeys(ctx, w, owner, command, binding, effect, keys)
	if err != nil {
		return zero, none, err
	}
	return identity.FeatureReceipt{Operation: registration.Operation, BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion}, removals, nil
}

func adminMFAResetFactorApprovalValidAt(now time.Time, original adminMFAResetApprovalOriginal) bool {
	return adminMFAResetApprovalTime(now) && !now.Before(original.capturedAt) && now.Before(original.validUntil)
}

// revokeAdminMFAResetSecurityKeys revokes each erased confirmed key's protocol
// credential through the WebAuthn participant under the reset command.
func revokeAdminMFAResetSecurityKeys(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, b identity.CommandBinding, effect adminMFAResetFactorEffect, keys *webauthnpg.Store) (AdminMFAResetSecurityKeyRemovals, error) {
	var out AdminMFAResetSecurityKeyRemovals
	if len(effect.securityKeys) == 0 {
		return out, nil
	}
	if keys == nil {
		return out, identity.ForbiddenError{}
	}
	scope := webauthn.CeremonyContext{CommandID: b.CommandID, TenantID: b.TenantID, UserID: b.UserID, ActorID: b.ActorID, CorrelationID: b.CorrelationID}
	for _, key := range effect.securityKeys {
		removal, err := keys.SecurityKeyAdminRemoval(webauthnpg.SecurityKeyAdminRemovalRequest{Context: scope, RPID: key.rpID, CredentialID: key.credential})
		if err != nil {
			return out, err
		}
		if err := removal.Apply(ctx, w, owner, command); err != nil {
			return out, err
		}
		out.removals = append(out.removals, removal)
	}
	return out, nil
}
