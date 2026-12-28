package mfapostgres

import (
	"context"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

func ssoOIDCSessionFactors(record session.Session) (session.SessionSpec, uint64, error) {
	return ssoSessionFactors(record, "sso-oidc")
}

func ssoSessionFactors(record session.Session, method string) (session.SessionSpec, uint64, error) {
	spec, err := record.Bindings()
	if err != nil || spec.Authentication.Kind != session.AuthenticationVerified || spec.Authentication.Proof.Method != method || spec.Authentication.Proof.Purpose != "session-issue" || spec.Authentication.Proof.Assurance != auth.AssuranceSingleFactor || record.MFAAuthentication() != (session.MFAAuthentication{}) {
		return session.SessionSpec{}, 0, invalidAuthority()
	}
	vector, err := spec.Authority.Bindings()
	key, keyErr := FactorAuthorityKey(spec.TenantID, spec.UserID)
	if err != nil || keyErr != nil || !vector.Organization.Present || vector.Passkey.Present || !vector.Factor.Present || vector.Factor.Binding.ScopeKey != key || vector.Factor.Binding.Version == 0 {
		return session.SessionSpec{}, 0, invalidAuthority()
	}
	return spec, vector.Factor.Binding.Version, nil
}

// ReadSSOOIDCSessionFactors checks the actual enterprise session's original
// known-empty factor generation on the primary. Only single-factor sso-oidc
// records with selected organization authority qualify; missing, enrolled or
// changed factor state denies without adopting another generation. Organization
// membership and its exact current authority remain separately owner-fenced.
// The pool is borrowed; maximum is 1ms..5s, bounded by earlier cancellation.
// Success creates no authentication, transaction or validity lease.
func ReadSSOOIDCSessionFactors(ctx context.Context, pool *database.Pool, record session.Session, maximum time.Duration) error {
	spec, version, err := ssoOIDCSessionFactors(record)
	if err != nil {
		return err
	}
	current, err := readKnownEmptyPrimary(ctx, pool, spec.TenantID, spec.UserID, maximum)
	if err != nil {
		return err
	}
	if current.Version() != version {
		return identity.ForbiddenError{}
	}
	return nil
}

// RequireSSOOIDCSessionFactors locks the original known-empty generation only
// for the exact registered same-user, same-tenant session revoke-one, the
// caller's own revoke-other or revoke-all, or audit-only Audit Export
// invocation. Revoke-one accepts that original target
// or the caller's same-user source session; the session owner must bind both
// and independently fence session, directory,
// linked credential, policy and organization authority in the same Work.
// Call in Apply and final checks, propagating every error to abort. Locks stay
// with the sole coordinator until commit or rollback. No factor, session, proof,
// transaction, refreshed authority or competing organization owner is created.
func RequireSSOOIDCSessionFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	spec, version, err := ssoOIDCSessionFactors(record)
	if err != nil {
		return err
	}
	return requireSSOSessionFactors(ctx, w, owner, spec, version)
}

// RequireSSOOIDCLogoutFactors locks the original known-empty factor generation
// for the exact native enterprise OIDC logout-start session and version. Unlike
// revoke-one admission, a same-user sibling session cannot supply this authority.
// The session owner must independently fence session, directory, credential,
// policy and organization authority in the same Work. Call in Apply and final
// checks; every error must abort the coordinator. Locks remain with that sole
// coordinator until commit or rollback. No factor, proof, session, refreshed
// authority or transaction is created; returned Work retains no authority.
func RequireSSOOIDCLogoutFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, record session.Session) error {
	if ctx == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	spec, version, err := ssoOIDCSessionFactors(record)
	if err != nil {
		return err
	}
	if err := w.RequireSSOOIDCLogoutScope(ctx, owner, spec.TenantID, spec.UserID, spec.SessionID, spec.Version); err != nil {
		return err
	}
	binding, _, _, err := w.FeatureScope(owner)
	if err != nil {
		return err
	}
	_, err = readKnownEmptyFactors(ctx, w, binding, spec.UserID, version)
	return err
}

func requireSSOSessionFactors(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, spec session.SessionSpec, version uint64) error {
	binding, feature, life, err := w.FeatureScope(owner)
	if err != nil || binding.ValidateFor(feature.Operation) != nil || binding.TenantID != spec.TenantID || binding.UserID != spec.UserID || binding.ActorKind != authorization.SubjectUser || string(binding.ActorID) != string(spec.UserID) || binding.AnonymousFlowID != "" {
		return invalidAuthority()
	}
	if !auditExportSessionFactorConsumer(binding, feature, life) && !ssoSessionRevokeOne(binding, feature, life, spec) && !ssoSessionRevokeSet(binding, feature, life, spec) {
		return invalidAuthority()
	}
	_, err = readKnownEmptyFactors(ctx, w, binding, spec.UserID, version)
	return err
}

var nativeSessionStore = kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}

// ssoSessionRevokeOne is native revoke-one of the original target or the
// caller's same-user source session.
func ssoSessionRevokeOne(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan, spec session.SessionSpec) bool {
	return f.Operation == session.RevokeOneOperation() && f.Contributor == nativeSessionStore && life.EventType == "session.revoked.v1" && life.EventIndex == 0 && life.BeforeVersion != 0 && life.BeforeVersion != ^uint64(0) && life.AfterVersion == life.BeforeVersion+1 && (b.RecordID != spec.SessionID || life.BeforeVersion == spec.Version)
}

// ssoSessionRevokeSet is native revoke-other or revoke-all by exact
// operation, on the caller's own original record only: the set's source is
// the caller, so no sibling session supplies this authority.
func ssoSessionRevokeSet(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan, spec session.SessionSpec) bool {
	return (f.Operation == session.RevokeOtherOperation() || f.Operation == session.RevokeAllOperation()) && f.Contributor == nativeSessionStore && life.EventType == "session.set-revoked.v1" && life.EventIndex == 0 && life.BeforeVersion != 0 && life.BeforeVersion != ^uint64(0) && life.AfterVersion == life.BeforeVersion+1 && b.RecordID == spec.SessionID && life.BeforeVersion == spec.Version
}
