package mfapostgres

import (
	"context"
	"strconv"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RequireTOTPSessionFactor fences the original confirmed TOTP enrollment and
// account-wide factor generation inside exact native session-revoke-one,
// session-refresh, current-session last-method preference, authenticated
// MFA-action, audit-only Audit Export, self-session organization selection
// or native security-key step-up Work.
// Directory, primary and policy must already be fenced.
// Locks are account, factor authority, then selected factor; the coordinator
// owns their lifetime and rollback. No secret, child or replay counter is read
// or changed, and historical continuation expiry is not session validity.
// Missing, changed or unavailable authority denies; return any error to abort.
func RequireTOTPSessionFactor(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, user identity.UserID, factorID string, expected TOTPSessionFactorState) error {
	if ctx == nil || expected.EnrollmentVersion == 0 || expected.AuthorityVersion == 0 {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	b, f, life, err := w.FeatureScope(owner)
	if err != nil || b.UserID != user || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(user) || !totpSessionFactorAllowed(b, f, life) {
		return invalidAuthority()
	}
	if _, err := identity.ParseCommandID(factorID); err != nil {
		return invalidAuthority()
	}
	return requireTOTPSessionFactor(ctx, w, b, user, factorID, expected)
}

// totpSessionFactorAllowed is the TOTP fence's whole allowlist: native
// session revoke and rotation, the session-owned consumers, the selected TOTP
// MFA actions, audit export and the native security-key step-up, removal
// and disable.
func totpSessionFactorAllowed(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	return nativeTOTPSessionFactorConsumer(b, f, life) || nativeTOTPMFAFactorConsumer(b, f) || auditExportSessionFactorConsumer(b, f, life) || securityKeyStepUpSessionFactorConsumer(b, f, life) || securityKeyRemovalSessionFactorConsumer(b, f, life)
}

func nativeTOTPSessionFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration, life kernel.LifecyclePlan) bool {
	if sessionOwnedFactorConsumer(b, f, life) {
		return true
	}
	if f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.session.store", Version: 1}) {
		return false
	}
	if nativeSessionRevokeOperation(b.OperationID) {
		return f.Operation.Owner == "identity/session"
	}
	// Native RotateOperation binds RecordID to the original self-owned session;
	// its single rotated event advances that record without renewing the proof.
	operation := identity.FeatureOperation{Owner: "identity/session", OperationID: "identity.session.refresh", SchemaID: "session-refresh", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if f.Operation != operation || b.ValidateFor(operation) != nil || b.ActorKind != authorization.SubjectUser || string(b.ActorID) != string(b.UserID) {
		return false
	}
	if life.BeforeVersion == 0 || life.BeforeVersion == ^uint64(0) {
		return false
	}
	return life == (kernel.LifecyclePlan{EventType: "session.rotated.v1", BeforeVersion: life.BeforeVersion, AfterVersion: life.BeforeVersion + 1})
}

func nativeTOTPMFAFactorConsumer(b identity.CommandBinding, f kernel.FeatureRegistration) bool {
	if b.SchemaVersion != 1 || f.Operation.Owner != "identity/mfa" || f.Contributor != (kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}) {
		return false
	}
	switch b.OperationID {
	case "identity.mfa.totp-verify":
		return b.SchemaID == "mfa-totp-step-up" || b.SchemaID == "mfa-totp-enrollment-confirm"
	case "identity.mfa.totp-uri":
		return b.SchemaID == "mfa-totp-uri"
	case "identity.mfa.recovery-regenerate":
		return b.SchemaID == "mfa-recovery-regenerate"
	case "identity.mfa.factor-update":
		return b.SchemaID == "mfa-factor-update"
	case "identity.mfa.disable":
		return b.SchemaID == "mfa-disable"
	case "identity.mfa.trusted-device-revoke":
		return b.SchemaID == "mfa-trusted-device-revoke"
	default:
		return false
	}
}

// Callers must first establish their exact registered consumer scope. This
// shared owner fence does not widen the exported session/MFA action allowlist.
type totpSessionFactorQueryer interface {
	Query(context.Context, string, ...any) (*kernel.WorkRows, error)
}

func requireTOTPSessionFactor(ctx context.Context, w totpSessionFactorQueryer, b identity.CommandBinding, user identity.UserID, factorID string, expected TOTPSessionFactorState) error {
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
	state, err := readFactorAuthorityQuery(ctx, w.Query, b, user, expected.AuthorityVersion)
	if err != nil {
		return err
	}
	if state.RequireEmailRecovery(b.TenantID, user) == nil {
		return identity.ForbiddenError{}
	}
	rows, err = w.Query(ctx, `SELECT enrollment_version::text FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND factor_id=$3 AND state=2 AND confirmed_at IS NOT NULL AND encrypted_secret IS NOT NULL FOR UPDATE`, string(b.TenantID), string(user), factorID)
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

func readSessionFactorRow(rows *kernel.WorkRows, value *string) error {
	if !rows.Next() {
		if rows.Err() != nil {
			return identity.UnavailableError{}
		}
		return identity.ForbiddenError{}
	}
	if rows.Scan(value) != nil || rows.Next() || rows.Err() != nil {
		return identity.UnavailableError{}
	}
	return nil
}
