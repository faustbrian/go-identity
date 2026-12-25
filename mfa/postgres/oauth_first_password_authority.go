package mfapostgres

import (
	"context"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// RequireOAuthFirstPasswordFactors locks the original OAuth session's known-empty
// MFA generation for the exact native first-password command during ApplyFeature
// or CheckFeatureCommit. Call serially after the original account and session
// locks, and return every failure to the sole coordinator to abort Work.
//
// The dedicated command must retain its original verifier/cookie/proof custody,
// and its proof must name this immutable session, version, tenant and user. This
// checks bindings, not cookie possession, signed proof provenance, freshness or
// permission to set a password; the native OAuth owner must establish those in
// the same Work. Missing, enrolled or changed factor authority denies without
// initialization, generation adoption, proof/session issuance or lease renewal.
// The coordinator owns Work, its deadlines and the row lock until closure. This
// opens no transaction, invokes no callback and starts no retry or goroutine.
func RequireOAuthFirstPasswordFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, record session.Session) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return err
	}

	spec, version, err := oauthSessionFactors(record)
	if err != nil {
		return err
	}
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil || oauthFirstPasswordFactorScope(command, binding, feature, life, spec) != nil {
		return invalidAuthority()
	}
	_, err = readKnownEmptyFactors(ctx, w, binding, spec.UserID, version)
	return err
}

func oauthFirstPasswordFactorScope(command identity.Command, binding identity.CommandBinding, feature kernel.FeatureRegistration, life kernel.LifecyclePlan, record session.SessionSpec) error {
	operation := identity.OAuthFirstPasswordOperation()
	if feature.Operation != operation || feature.Contributor != kernel.FirstPasswordRegistration().Contributor || life != (kernel.LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}) || binding.ValidateFor(operation) != nil {
		return invalidAuthority()
	}
	if binding.TenantID != record.TenantID || binding.UserID != record.UserID || binding.ActorKind != authorization.SubjectUser || binding.ActorID != identity.ActorID(record.UserID) || binding.AnonymousFlowID != "" {
		return invalidAuthority()
	}
	metadata, ok := command.OAuthFirstPasswordFeature()
	if !ok || metadata.Binding != binding || metadata.Operation != operation {
		return invalidAuthority()
	}
	_, _, proof, ok := command.OAuthFirstPasswordCustody()
	if !ok || proof.Proof.Tenant != string(record.TenantID) || proof.Proof.Subject != string(record.UserID) || proof.SessionID != string(record.SessionID) || proof.SessionVersion != record.Version {
		return invalidAuthority()
	}
	return nil
}
