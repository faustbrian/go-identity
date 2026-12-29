package mfapostgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// SecurityKeySessionFactorState is the current confirmed security-key factor
// row version and account factor generation. It is not proof or a renewable
// lease: a session compares it with its recorded factor and generation.
type SecurityKeySessionFactorState struct{ EnrollmentVersion, AuthorityVersion uint64 }

// SecurityKeySessionFactorReader borrows the primary pool and a bounded read
// budget. It owns no transaction, cache or goroutine and is safe for
// concurrent reads. Missing security-key storage is unavailable, not absence.
type SecurityKeySessionFactorReader struct {
	pool            *database.Pool
	maximumDuration time.Duration
}

// NewSecurityKeySessionFactorReader validates an at most five-second budget
// without IO. The pool stays caller-owned.
func NewSecurityKeySessionFactorReader(pool *database.Pool, maximum time.Duration) (*SecurityKeySessionFactorReader, error) {
	if pool == nil || pool.Raw() == nil || maximum <= 0 || maximum > 5*time.Second {
		return nil, invalidAuthority()
	}
	return &SecurityKeySessionFactorReader{pool: pool, maximumDuration: maximum}, nil
}

// Read resolves the account's confirmed security-key factor for a session:
// an active account, the confirmed factor and an account generation with
// active factors. A removed or foreign factor denies; outage and corruption
// are unavailable. No read renews authentication.
func (r *SecurityKeySessionFactorReader) Read(ctx context.Context, tenant identity.TenantID, user identity.UserID, factor string) (SecurityKeySessionFactorState, error) {
	if ctx == nil || r == nil || r.pool == nil || r.pool.Raw() == nil || r.maximumDuration <= 0 {
		return SecurityKeySessionFactorState{}, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return SecurityKeySessionFactorState{}, err
	}
	if _, err := identity.ParseIdentifierID(string(tenant)); err != nil {
		return SecurityKeySessionFactorState{}, invalidAuthority()
	}
	if _, err := identity.ParseIdentifierID(string(user)); err != nil {
		return SecurityKeySessionFactorState{}, invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factor); err != nil {
		return SecurityKeySessionFactorState{}, invalidAuthority()
	}
	ctx, stop := context.WithTimeout(ctx, r.maximumDuration)
	defer stop()
	var row, epoch string
	err := r.pool.Raw().QueryRow(ctx, `SELECT f.row_version::text,a.version::text
FROM identity_mfa.security_key_factors f
JOIN identity_mfa.factor_authorities a ON a.tenant_id=f.tenant_id AND a.user_id=f.user_id
JOIN identity.users u ON u.tenant_id=f.tenant_id AND u.user_id=f.user_id
WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.factor_id=$3 AND a.active_factors BETWEEN 1 AND 64 AND u.status='active'`, string(tenant), string(user), factor).Scan(&row, &epoch)
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return SecurityKeySessionFactorState{}, cause
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return SecurityKeySessionFactorState{}, identity.ForbiddenError{}
		}
		return SecurityKeySessionFactorState{}, identity.UnavailableError{}
	}
	e, err := strconv.ParseUint(row, 10, 64)
	v, other := strconv.ParseUint(epoch, 10, 64)
	if err != nil || other != nil || e == 0 || v == 0 {
		return SecurityKeySessionFactorState{}, identity.UnavailableError{}
	}
	return SecurityKeySessionFactorState{EnrollmentVersion: e, AuthorityVersion: v}, nil
}

// Format redacts the borrowed pool.
func (*SecurityKeySessionFactorReader) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("mfapostgres.SecurityKeySessionFactorReader(redacted)"))
}

// MarshalJSON rejects implicit export.
func (*SecurityKeySessionFactorReader) MarshalJSON() ([]byte, error) { return nil, invalidAuthority() }

// MarshalText rejects implicit export.
func (*SecurityKeySessionFactorReader) MarshalText() ([]byte, error) { return nil, invalidAuthority() }

// RequireSecurityKeySessionFactor fences a security-key session's confirmed
// factor at its recorded row version and the exact account factor generation
// inside the protected Work of an allowed consumer: native session revoke-one,
// revoke-other and revoke-all, native session rotation of the self-owned
// record, the session owner's own audit export, the session-owned
// last-login preference, organization selection, OAuth logout start and OIDC
// end-session, and the native security-key step-up. Other consumers,
// including MFA management actions, are refused. Locks follow account,
// factor authority, then factor
// and stay with the coordinator. Missing, stale or unavailable state denies;
// propagate every error to abort.
func RequireSecurityKeySessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, user identity.UserID, factorID string, expected SecurityKeySessionFactorState) error {
	if ctx == nil || expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	b, f, life, err := w.FeatureScope(owner)
	if err != nil {
		return invalidAuthority()
	}
	if !securityKeySessionFactorAllowed(b, f, life) || b.UserID != user || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(user) {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	return requireSecurityKeySessionFactor(ctx, w, b, user, factorID, expected)
}

// Callers establish their own exact consumer scope before sharing these native
// locks. This does not broaden RequireSecurityKeySessionFactor's allowlist.
func requireSecurityKeySessionFactor(ctx context.Context, w kernel.Work, b identity.CommandBinding, user identity.UserID, factorID string, expected SecurityKeySessionFactorState) error {
	rows, err := w.Query(ctx, `SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id=$2 AND status='active' FOR SHARE`, string(b.TenantID), string(user))
	if err != nil {
		return identity.UnavailableError{}
	}
	var current string
	err = readSessionFactorRow(rows, &current)
	rows.Close()
	if err != nil {
		return err
	}
	state, err := readFactorAuthority(ctx, w, b, user, expected.AuthorityVersion)
	if err != nil {
		return err
	}
	if state.RequireEmailRecovery(b.TenantID, user) == nil {
		return identity.ForbiddenError{}
	}
	rows, err = w.Query(ctx, `SELECT row_version::text FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 FOR SHARE`, string(b.TenantID), string(user), factorID)
	if err != nil {
		return identity.UnavailableError{}
	}
	err = readSessionFactorRow(rows, &current)
	rows.Close()
	if err != nil {
		return err
	}
	if current != strconv.FormatUint(expected.EnrollmentVersion, 10) {
		return identity.ForbiddenError{}
	}
	return identity.CallerCause(ctx)
}

func nativeSecurityKeySessionFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}) {
		return false
	}
	if nativeSessionRevokeOperation(b.OperationID) {
		return f.Operation.Owner == "identity/session"
	}
	return nativeSessionRotationConsumer(b, f, life)
}

// nativeSessionRotationConsumer is native RotateOperation on the self-owned
// original record: its single rotated event advances that record by one
// version without renewing the proof.
func nativeSessionRotationConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	operation := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.refresh", SchemaID: "session-refresh", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if f.Operation != operation || b.ValidateFor(operation) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) {
		return false
	}
	if life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) {
		return false
	}
	return life == (kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: life.BeforeVersion, AfterVersion: life.BeforeVersion + 1})
}

// nativeSessionRevokeOperation is the session store's own caller-owned
// revocations: revoke-one and the bounded revoke-other and revoke-all sets.
func nativeSessionRevokeOperation(operation string) bool {
	return operation == "identity.session.revoke-one" || operation == "identity.session.revoke-other" || operation == "identity.session.revoke-all"
}

// securityKeySessionFactorAllowed is the security-key fence's whole
// allowlist: native session revoke and rotation, audit export, the
// session-owned consumers and this package's security-key step-up,
// self-service security-key removal and security-key disable. Other MFA
// management actions are not on it.
func securityKeySessionFactorAllowed(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	return nativeSecurityKeySessionFactorConsumer(b, f, life) || auditExportSessionFactorConsumer(b, f, life) || sessionOwnedFactorConsumer(b, f, life) || securityKeyStepUpSessionFactorConsumer(b, f, life) || securityKeyRemovalSessionFactorConsumer(b, f, life)
}

// securityKeyStepUpSessionFactorConsumer is the native security-key
// step-up on the caller's own session: options, which moves no record, and
// verify, which advances the asserted credential by one version. Its session
// guard fences the session's completion factor here; the step-up's own fence
// separately holds the key it asserts.
func securityKeyStepUpSessionFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return false
	}
	verify := f.Operation == securityKeyStepUpOperation(true)
	if !verify && f.Operation != securityKeyStepUpOperation(false) || b.ValidateFor(f.Operation) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) {
		return false
	}
	if !verify {
		return life == kernel.LifecyclePlan{EventType: "mfa.security-key.step-up-challenge-created.v1"}
	}
	if life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) {
		return false
	}
	return life == kernel.LifecyclePlan{EventType: "factor.verified.v1", BeforeVersion: life.BeforeVersion, AfterVersion: life.BeforeVersion + 1}
}

// securityKeyRemovalSessionFactorConsumer admits the account holder's own
// security-key removal and MFA disable over a security key: either native
// operation under the MFA contributor, by the acting user on their own
// record, advancing the factor generation by exactly one under
// factor.removed.v1.
func securityKeyRemovalSessionFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) || f.Operation != securityKeyFactorUpdateOperation() && f.Operation != securityKeyDisableOperation() ||
		b.ValidateFor(f.Operation) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) || b.RecordID != string(b.UserID) ||
		life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) {
		return false
	}
	return life == kernel.LifecyclePlan{EventType: "factor.removed.v1", BeforeVersion: life.BeforeVersion, AfterVersion: life.BeforeVersion + 1}
}
