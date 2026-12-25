package mfapostgres

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// ReadPhoneOTPMFASigninFactors observes the selected phone recipient's existing
// factor generation without assuming that missing state means no MFA. Known
// empty state permits the selected service's ordinary branch; enrolled state
// still requires the phase-local confirmed-TOTP fences below before comparison.
// This preliminary observation is neither authentication nor a freshness lease.
// The pool is borrowed, maximum is 1ms..5s, and no transaction/retry is owned.
func ReadPhoneOTPMFASigninFactors(ctx context.Context, pool *database.Pool, tenant identity.TenantID, user identity.UserID, maximum time.Duration) (mfa.FactorAuthority, error) {
	return readPrimaryFactorState(ctx, pool, tenant, user, maximum)
}

// RequirePhoneOTPMFAAttemptFactors requires the original selected phone-MFA
// user/version in this exact owner's counted callback, then locks current factor
// authority and requires independently confirmed TOTP before any SMS comparison
// or debit. Ordinary phone-SFA/OTP handles deny before querying. Errors must abort
// the sole callback transaction; no code, factor proof or session is returned.
func RequirePhoneOTPMFAAttemptFactors(ctx context.Context, w kernel.OTPAttemptWork, owner kernel.PhoneOTPMFAChallengeContributor, user identity.UserID, version uint64) error {
	if err := validateOTPSigninFactorRequest(ctx, user, version); err != nil {
		return err
	}
	scope, err := w.PhoneOTPMFAChallenge(owner, user, version)
	if err != nil {
		return err
	}
	b, err := w.Binding(owner)
	if err != nil {
		return err
	}
	return requirePhoneOTPMFAFactors(ctx, w.Query, b.Command, scope)
}

// RequirePhoneOTPMFAReservationFactors repeats the selected original-generation
// and confirmed-TOTP fence in this exact owner's reservation/rebind callback.
// It adopts no newer generation and does not compare the code, mutate factor
// state, issue a continuation, open a transaction or expose general Work.
func RequirePhoneOTPMFAReservationFactors(ctx context.Context, w kernel.OTPReservationWork, owner kernel.PhoneOTPMFAChallengeContributor, user identity.UserID, version uint64) error {
	if err := validateOTPSigninFactorRequest(ctx, user, version); err != nil {
		return err
	}
	scope, err := w.PhoneOTPMFAChallenge(owner, user, version)
	if err != nil {
		return err
	}
	b, err := w.Binding(owner)
	if err != nil {
		return err
	}
	return requirePhoneOTPMFAFactors(ctx, w.Query, b.Command, scope)
}

// RequirePhoneOTPMFAApplyFactors fences the same selected recipient/generation
// and confirmed TOTP during protected current admission. The existing authority
// row lock stabilizes factor lifecycle through the sole Work; no factor is
// authenticated and finalization must repeat the unchanged original fence.
func RequirePhoneOTPMFAApplyFactors(ctx context.Context, w kernel.OTPApplyWork, owner kernel.PhoneOTPMFAChallengeContributor, user identity.UserID, version uint64) error {
	if err := validateOTPSigninFactorRequest(ctx, user, version); err != nil {
		return err
	}
	scope, err := w.PhoneOTPMFAChallenge(owner, user, version)
	if err != nil {
		return err
	}
	b, err := w.Binding(owner)
	if err != nil {
		return err
	}
	return requirePhoneOTPMFAFactors(ctx, w.Query, b.Command, scope)
}

// RequirePhoneOTPMFAFinalizeFactors rechecks the original generation and actual
// confirmed TOTP immediately before OTP finalization. Missing, stale, withdrawn
// or foreign state aborts all provisional continuation/child/OTP effects. The
// borrowed phase retains no handle and neither creates nor renews authority.
func RequirePhoneOTPMFAFinalizeFactors(ctx context.Context, w kernel.OTPFinalizeWork, owner kernel.PhoneOTPMFAChallengeContributor, user identity.UserID, version uint64) error {
	if err := validateOTPSigninFactorRequest(ctx, user, version); err != nil {
		return err
	}
	scope, err := w.PhoneOTPMFAChallenge(owner, user, version)
	if err != nil {
		return err
	}
	b, err := w.Binding(owner)
	if err != nil {
		return err
	}
	return requirePhoneOTPMFAFactors(ctx, w.Query, b.Command, scope)
}

// This is an ephemeral read result, never accepted from a caller, persisted or
// treated as proof. Its only producer reads the exact borrowed phase below.
type phoneOTPMFAFactorObservation struct {
	tenant   identity.TenantID
	user     identity.UserID
	version  uint64
	enrolled bool
	totp     string
}

func requirePhoneOTPMFAFactors(ctx context.Context, query factorAuthorityQuery, b identity.CommandBinding, scope kernel.MFAContinuationPlan) error {
	observed, err := readPhoneOTPMFAFactorObservation(ctx, query, b, scope)
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		return err
	}
	if err := requirePhoneOTPMFAFactorObservation(b, scope, observed); err != nil {
		return err
	}
	return identity.CallerCause(ctx)
}

func readPhoneOTPMFAFactorObservation(ctx context.Context, query factorAuthorityQuery, b identity.CommandBinding, scope kernel.MFAContinuationPlan) (phoneOTPMFAFactorObservation, error) {
	state, err := readFactorAuthorityQuery(ctx, query, b, scope.UserID, scope.FactorVersion)
	if err != nil {
		return phoneOTPMFAFactorObservation{}, err
	}
	o := phoneOTPMFAFactorObservation{tenant: b.TenantID, user: scope.UserID, version: state.Version(), enrolled: state.RequireEmailRecovery(b.TenantID, scope.UserID) != nil}
	if !o.enrolled {
		return o, nil
	}
	// All factor lifecycle mutations fence the same authority row already locked
	// above; this uses the existing confirmed-secret TOTP eligibility predicate.
	rows, err := query(ctx, `SELECT factor_id FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=2 AND confirmed_at IS NOT NULL AND encrypted_secret IS NOT NULL LIMIT 1`, string(b.TenantID), string(scope.UserID))
	if err != nil {
		return phoneOTPMFAFactorObservation{}, identity.UnavailableError{}
	}
	defer rows.Close()
	if !rows.Next() {
		if rows.Err() != nil {
			return phoneOTPMFAFactorObservation{}, identity.UnavailableError{}
		}
		return o, nil
	}
	if rows.Scan(&o.totp) != nil || rows.Next() || rows.Err() != nil {
		return phoneOTPMFAFactorObservation{}, identity.UnavailableError{}
	}
	return o, identity.CallerCause(ctx)
}

func requirePhoneOTPMFAFactorObservation(b identity.CommandBinding, scope kernel.MFAContinuationPlan, o phoneOTPMFAFactorObservation) error {
	if o.tenant != b.TenantID || o.user != scope.UserID || o.version == 0 || o.version != scope.FactorVersion || !o.enrolled {
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(o.totp); err != nil {
		return identity.ForbiddenError{}
	}
	return nil
}
