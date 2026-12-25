package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// RecoverPhoneOTPContinuation compares original MFA-owned scope with the exact
// native phone owner's frozen challenge and consuming OTP inside recovery Work.
// Missing evidence votes only for this participant's noncommit; the coordinator
// still reconciles every owner. Corrupt or conflicting evidence stays Unknown.
// Original scope remains evidence after expiry or terminal factor attempts: no
// live authority, proof, session, renewed lifetime or credential is returned.
// No transaction, rows or handle is retained beyond this borrowed invocation.
func RecoverPhoneOTPContinuation(ctx context.Context, w kernel.RecoveryWork, owner kernel.PhoneOTPMFAChallengeContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	challenge, err := w.PhoneOTPMFAChallenge(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	primary, err := w.OTPBinding(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	_, found, err := readPhoneOTPContinuation(ctx, recoveryWorkStore(w.Query, nil).sql.query, primary, challenge, false)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if !found {
		return kernel.RecoveryNotCommitted, nil
	}
	return kernel.RecoveryCommitted, nil
}

// ReadPhoneOTPContinuation restores original pending metadata after the caller
// obtained the exact committed phone-MFA plan and consuming attempt through the
// coordinator's current disclosure policy and original browser possession. The
// binding/plan are correlation, not authority to disclose this private scope.
// The original command must actually be committed with matching fingerprint and
// generation. Mutable state, attempts and expiry never renew or erase original
// metadata. No proof, factor clearance or session is returned; the current MFA
// owners independently enforce live completion. Missing/corrupt/disposed scope
// denies. Pool is borrowed; maximum is 1ms..5s and earlier deadlines win.
func ReadPhoneOTPContinuation(ctx context.Context, pool *database.Pool, primary kernel.OTPReservationBinding, challenge kernel.MFAContinuationPlan, maximum time.Duration) (mfa.PartialAuthContinuation, error) {
	if ctx == nil || pool == nil || pool.Raw() == nil || maximum < time.Millisecond || maximum > 5*time.Second {
		return mfa.PartialAuthContinuation{}, invalidAuthority()
	}
	bounded, cancel := context.WithTimeout(ctx, maximum)
	defer cancel()
	query := func(ctx context.Context, sql string, args []any, dst ...any) error {
		return pool.Raw().QueryRow(ctx, sql, args...).Scan(dst...)
	}
	c, found, err := readPhoneOTPContinuation(bounded, query, primary, challenge, true)
	if err != nil {
		return mfa.PartialAuthContinuation{}, err
	}
	if !found {
		return mfa.PartialAuthContinuation{}, identity.ForbiddenError{}
	}
	return c, nil
}

func readPhoneOTPContinuation(ctx context.Context, query func(context.Context, string, []any, ...any) error, primary kernel.OTPReservationBinding, challenge kernel.MFAContinuationPlan, committed bool) (mfa.PartialAuthContinuation, bool, error) {
	deny := func(err error) (mfa.PartialAuthContinuation, bool, error) {
		return mfa.PartialAuthContinuation{}, false, err
	}
	if ctx == nil || query == nil {
		return deny(invalidAuthority())
	}
	if err := identity.CallerCause(ctx); err != nil {
		return deny(err)
	}
	b := primary.Command
	if b.OperationID != "identity.phone.signin" || b.SchemaID != "identity.phone.signin.native-v1" || b.SchemaVersion != 1 || b.UserID != "" || b.RecordID != "" || b.PolicyVersion == 0 || primary.Plan.Mode != kernel.OTPConsume || primary.Plan.AttemptFingerprint == ([32]byte{}) {
		return deny(invalidAuthority())
	}
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(id) != 16 {
		return deny(invalidAuthority())
	}
	if _, err := identity.ParseIdentifierID(string(b.TenantID)); err != nil {
		return deny(invalidAuthority())
	}
	if _, err := identity.ParsePreAuthTransactionID(b.AnonymousFlowID); err != nil {
		return deny(invalidAuthority())
	}
	var child, user, source string
	var digest, wire []byte
	var attempts uint32
	var issued, expires time.Time
	var original bool
	// The unique original command is the lookup key. Filtering by the expected
	// child/digest would misclassify conflicting evidence as no committed effect.
	err = query(ctx, phoneOTPContinuationHistorySQL, []any{string(b.TenantID), id, committed}, &child, &user, &source, &digest, &wire, &attempts, &issued, &expires, &original)
	defer clear(wire)
	if err != nil {
		if identity.CallerCause(ctx) != nil {
			return deny(identity.CallerCause(ctx))
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return mfa.PartialAuthContinuation{}, false, nil
		}
		return deny(identity.UnavailableError{})
	}
	if !original || child != string(challenge.ID) || user != string(challenge.UserID) || source != b.AnonymousFlowID || !bytes.Equal(digest, challenge.ScopeDigest[:]) || !issued.Equal(challenge.IssuedAt) || !expires.Equal(challenge.ExpiresAt) {
		return deny(identity.UnavailableError{})
	}
	c, err := decodeContinuationScope(wire, challenge.ScopeDigest, mfa.Pending, 1, attempts)
	if err != nil || !phoneOTPContinuationMatches(c, primary, challenge) {
		return deny(identity.UnavailableError{})
	}
	if err := identity.CallerCause(ctx); err != nil {
		return deny(err)
	}
	return c, true, nil
}

const phoneOTPContinuationHistorySQL = `SELECT c.continuation_id,c.user_id,c.source_preauth_id,c.scope_digest,c.original_scope,c.max_attempts,c.issued_at,c.expires_at,
COALESCE(c.origin_fingerprint=k.fingerprint AND c.origin_generation<=j.generation AND (NOT $3::boolean OR c.origin_generation=j.generation AND j.state='committed'),false)
FROM identity_mfa.continuations c
LEFT JOIN identity.identity_command_id_claims k ON k.command_id=c.origin_command_id AND k.tenant_id=c.tenant_id AND k.purpose=c.origin_purpose
LEFT JOIN identity.commands j ON j.command_id=c.origin_command_id AND j.tenant_id=c.tenant_id AND j.purpose=c.origin_purpose
WHERE c.tenant_id=$1 AND c.origin_purpose='identity.phone.signin' AND c.origin_command_id=$2`
