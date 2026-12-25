package mfapostgres

import (
	"context"
	"strings"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireFirstPasswordFactors fences the original known-empty factor generation
// for the exact native existing-user first-password owner. The dedicated joint
// command must retain password.factor-version as uint64 equal to expectedVersion;
// missing or unknown password.factor-* fields deny. Call after original account
// and session admission during OTP admission, Apply and final commit. The row
// stays locked until the sole coordinator closes Work. Missing, changed, enrolled
// or corrupt state denies without initialization, fallback or renewed freshness.
// This grants no code, session, password or mutation authority. The native owner
// must independently preserve and check original OTP/session validity and return
// every error to the coordinator. No transaction, retry or goroutine is created.
func RequireFirstPasswordFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, expectedVersion uint64) (mfa.FactorAuthority, error) {
	if ctx == nil || owner == nil || expectedVersion == 0 {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return mfa.FactorAuthority{}, err
	}
	if err := w.RequireFirstPasswordCommand(ctx, owner, command); err != nil {
		return mfa.FactorAuthority{}, err
	}
	spec, ok := command.PasswordFirstSetFeature()
	if !ok {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	binding, registration, _, err := w.FeatureScope(owner)
	if err != nil {
		return mfa.FactorAuthority{}, invalidAuthority()
	}
	user, err := firstPasswordFactorSubject(spec, binding, registration, expectedVersion)
	if err != nil {
		return mfa.FactorAuthority{}, err
	}
	return readKnownEmptyFactors(ctx, w, binding, user, expectedVersion)
}

func firstPasswordFactorSubject(spec identity.FeatureCommandSpec, binding identity.CommandBinding, registration kernel.FeatureRegistration, expectedVersion uint64) (identity.UserID, error) {
	operation := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.set", SchemaID: "password-set", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	contributor := kernel.ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
	if expectedVersion == 0 || spec.Binding != binding || spec.Operation != operation || registration.Operation != operation || registration.Contributor != contributor || binding.ValidateFor(operation) != nil {
		return "", invalidAuthority()
	}
	if binding.AnonymousFlowID != "" || binding.ActorKind != authorization.SubjectUser || string(binding.ActorID) != string(binding.UserID) {
		return "", invalidAuthority()
	}
	matched := false
	for _, field := range spec.Fields {
		if field.Name == "password.factor-version" {
			if matched || field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 != expectedVersion {
				return "", invalidAuthority()
			}
			matched = true
		} else if strings.HasPrefix(field.Name, "password.factor-") {
			return "", invalidAuthority()
		}
	}
	if !matched {
		return "", invalidAuthority()
	}
	return binding.UserID, nil
}
