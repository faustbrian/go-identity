package mfapostgres

import (
	"context"
	"encoding/base64"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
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
	var zero identity.FeatureReceipt
	if ctx == nil || approval.state == nil || approval.state.reset != command {
		return zero, invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	binding, registration, life, err := w.FeatureScope(owner)
	if err != nil || registration.Operation != adminMFAResetOperation() ||
		!adminMFAResetActorTOTPScopeMatches(command, binding, registration, life, identity.UserID(binding.ActorID)) {
		return zero, invalidAuthority()
	}
	if err := approval.validate(command, binding, registration, life); err != nil {
		return zero, err
	}
	if err := approval.requireOriginalWork(w, owner); err != nil {
		return zero, err
	}
	original := approval.state.original
	want := original.intent.Spec()
	if want.TenantID != binding.TenantID || want.UserID != binding.UserID || want.AdministratorID != binding.ActorID ||
		want.ExpectedAuthorityVersion != life.BeforeVersion || original.policyID != binding.PolicyID || original.policyVersion != binding.PolicyVersion {
		return zero, invalidAuthority()
	}
	reserved, err := lockOriginalAdminMFAResetApproval(ctx, adminMFAResetApprovalStore{sql: completionTOTPStore(w)}, original)
	if err != nil {
		return zero, err
	}
	if len(reserved) != 16 || base64.RawURLEncoding.EncodeToString(reserved) != string(binding.CommandID) {
		return zero, identity.ForbiddenError{}
	}
	store := adminMFAResetFactorEffectStore{
		query: func(ctx context.Context, query string, args ...any) (adminMFAResetEffectRows, error) {
			return w.Query(ctx, query, args...)
		},
		exec: w.Exec,
	}
	effect, err := lockAdminMFAResetFactorEffect(ctx, store, binding, original.intent, profiles)
	if err != nil {
		return zero, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	if !adminMFAResetFactorApprovalValidAt(now, original) {
		return zero, identity.ForbiddenError{}
	}
	if err := stageAdminMFAResetFactorEffect(ctx, store, effect); err != nil {
		return zero, err
	}
	return identity.FeatureReceipt{Operation: registration.Operation, BeforeVersion: life.BeforeVersion, AfterVersion: life.AfterVersion}, nil
}

func adminMFAResetFactorApprovalValidAt(now time.Time, original adminMFAResetApprovalOriginal) bool {
	return adminMFAResetApprovalTime(now) && !now.Before(original.capturedAt) && now.Before(original.validUntil)
}
