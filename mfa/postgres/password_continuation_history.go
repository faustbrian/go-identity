package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// VerifyHistoricalPasswordContinuation checks the MFA owner's immutable
// association for a native email, username or phone password-signin challenge.
// The caller must already have admitted the disposal or original committed
// history read and authenticated binding and plan through the command owner.
// primaryDigest is the password owner's canonical signed non-final primary
// record digest, not a command fingerprint or a completed authentication proof.
//
// It borrows the caller's primary PostgreSQL transaction without beginning,
// committing, rolling back or retaining it. One read is limited to five seconds;
// an earlier caller deadline wins. Missing or inconsistent evidence denies;
// storage failures are redacted and cancellation is preserved. Terminal or
// expired continuations remain historical evidence: no live factor, attempt,
// user status or permission is checked or returned. Success grants no primary,
// factor, child disclosure, state-transition or session authority. Callers must
// serialize use of their transaction and propagate failure before disposal.
func VerifyHistoricalPasswordContinuation(ctx context.Context, tx pgx.Tx, binding identity.CommandBinding, plan kernel.MFAContinuationPlan, primaryDigest [32]byte) error {
	if ctx == nil {
		return identity.ForbiddenError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if tx == nil || primaryDigest == ([32]byte{}) || plan.ScopeDigest == ([32]byte{}) || plan.PolicyVersion == 0 || plan.FactorVersion == 0 {
		return identity.ForbiddenError{}
	}
	if binding.PolicyVersion != plan.PolicyVersion || binding.UserID != "" || binding.RecordID != "" || binding.LinkMode != 0 {
		return identity.ForbiddenError{}
	}
	switch binding.OperationID {
	case "identity.password.signin", "identity.username.signin", "identity.phone.password-signin":
	default:
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(binding.CommandID)); err != nil {
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(binding.AnonymousFlowID); err != nil {
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParseCommandID(string(plan.ID)); err != nil {
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParseIdentifierID(string(binding.TenantID)); err != nil {
		return identity.ForbiddenError{}
	}
	if _, err := identity.ParseIdentifierID(string(plan.UserID)); err != nil {
		return identity.ForbiddenError{}
	}
	commandID, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
	if err != nil || len(commandID) != 16 {
		return identity.ForbiddenError{}
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var child, user, source, erasedCascade, erasedGeneration string
	var digest, wire, erasedPrimaryDigest []byte
	var maximum int32
	var issued, expires time.Time
	var original bool
	// The native password Apply commits its continuation and journal atomically;
	// a committed original has no later takeover generation. Unlike recovery's
	// pending reconciliation, this historical association requires exact equality.
	err = tx.QueryRow(bounded, `SELECT c.continuation_id,c.user_id,c.source_preauth_id,c.scope_digest,
CASE WHEN octet_length(c.original_scope)<=$4 THEN c.original_scope ELSE ''::bytea END,
c.max_attempts,c.issued_at,c.expires_at,
COALESCE(c.origin_fingerprint=k.fingerprint AND c.origin_generation=j.generation AND j.state='committed',false),
CASE WHEN c.original_scope IS NULL THEN COALESCE(to_jsonb(c)->>'scope_erased_cascade_id','') ELSE '' END,
CASE WHEN c.original_scope IS NULL THEN COALESCE(to_jsonb(c)->>'scope_erased_generation','') ELSE '' END,
CASE WHEN c.original_scope IS NULL THEN (to_jsonb(c)->>'scope_erased_primary_digest')::bytea ELSE NULL::bytea END
FROM identity_mfa.continuations c
LEFT JOIN identity.identity_command_id_claims k ON k.command_id=c.origin_command_id AND k.tenant_id=c.tenant_id AND k.purpose=c.origin_purpose
LEFT JOIN identity.commands j ON j.command_id=c.origin_command_id AND j.tenant_id=c.tenant_id AND j.purpose=c.origin_purpose
WHERE c.tenant_id=$1 AND c.origin_purpose=$2 AND c.origin_command_id=$3`, string(binding.TenantID), binding.OperationID, commandID, maximumContinuationScope).Scan(&child, &user, &source, &digest, &wire, &maximum, &issued, &expires, &original, &erasedCascade, &erasedGeneration, &erasedPrimaryDigest)
	defer clear(wire)
	defer clear(erasedPrimaryDigest)
	if err != nil {
		if cause := identity.CallerCause(bounded); cause != nil {
			return cause
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return identity.ForbiddenError{}
		}
		return identity.UnavailableError{}
	}
	if err := identity.CallerCause(bounded); err != nil {
		return err
	}
	if !original || child != string(plan.ID) || user != string(plan.UserID) || source != binding.AnonymousFlowID || !bytes.Equal(digest, plan.ScopeDigest[:]) {
		return identity.ForbiddenError{}
	}
	if maximum <= 0 || maximum > 100 || !issued.Equal(plan.IssuedAt) || !expires.Equal(plan.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	if len(wire) == 0 {
		// Scope disposal retains only the original signed-primary association.
		// JSON projection avoids requiring the optional erasure columns before
		// their migration, and cannot supply a fallback for a present scope.
		if _, err := identity.ParseCascadeID(erasedCascade); err != nil {
			return identity.ForbiddenError{}
		}
		generation, err := strconv.ParseUint(erasedGeneration, 10, 64)
		expectedPrimaryHistory := continuationPrimaryHistoryDigest(primaryDigest, plan.PolicyVersion, plan.FactorVersion)
		if err != nil || generation == 0 || strconv.FormatUint(generation, 10) != erasedGeneration || !bytes.Equal(erasedPrimaryDigest, expectedPrimaryHistory[:]) {
			return identity.ForbiddenError{}
		}
		return identity.CallerCause(bounded)
	}
	// original_scope is always the canonical initial pending projection. Restore
	// that projection only; current state and remaining attempts cannot change
	// which signed non-final primary created this historical child.
	c, err := decodeContinuationScope(wire, plan.ScopeDigest, mfa.Pending, 1, uint32(maximum))
	if err != nil {
		return identity.ForbiddenError{}
	}
	s, err := c.Bindings()
	if err != nil || !legacyPrimaryContinuationOrigin(s) {
		return identity.ForbiddenError{}
	}
	if string(s.ID) != child || string(s.SubjectID) != user || s.TenantID != binding.TenantID || string(s.SourcePreAuthID) != source {
		return identity.ForbiddenError{}
	}
	if s.PolicyVersion != plan.PolicyVersion || s.FactorVersion != plan.FactorVersion || !s.IssuedAt.Equal(plan.IssuedAt) || !s.ExpiresAt.Equal(plan.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	// The native producer in password/postgres/mfa_signin_service.go supplies
	// the same original expiry to the signed primary and its continuation.
	if string(s.PrimaryProofID) != string(binding.CommandID) || s.PrimaryProofDigest != primaryDigest || !s.PrimaryProofExpiresAt.Equal(plan.ExpiresAt) {
		return identity.ForbiddenError{}
	}
	return identity.CallerCause(bounded)
}
