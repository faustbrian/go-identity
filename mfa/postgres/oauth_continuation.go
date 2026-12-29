package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

const oauthSigninPurpose = "identity.oauth.callback"

// PersistOAuthContinuation stores the pending challenge after an OAuth signin
// whose sealed output required an enrolled factor, during the registered
// identity.oauth.mfa-challenge owner's protected Apply. The owner must first
// authenticate that signin's retained sealed output and the original browser
// flow in this Work. The continuation's origin is the signin command
// (identity.oauth.callback), not this challenge. That signin ends through the
// kernel's preparation-refusal terminal (aborted, class denied) with its
// sealed output retained, and its claim must be intact. Frozen child scope, the selected user and the current
// enrolled factor generation must agree, and at least one selected primary
// factor must be confirmed. No provider token is stored. This neither
// verifies a factor nor issues a capability or session. Duplicate insertion
// never resets attempts or expiry; propagate every error to the coordinator.
func PersistOAuthContinuation(ctx context.Context, w kernel.Work, owner kernel.OAuthMFAChallengeContributor, command identity.Command, c mfa.PartialAuthContinuation) error {
	if ctx == nil || owner == nil {
		return invalidAuthority()
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return err
	}
	challenge, err := w.OAuthMFAChallenge(owner)
	if err != nil {
		return err
	}
	b, _, _, err := w.FeatureCommandIdentity(owner)
	if err != nil {
		return err
	}
	if !oauthContinuationMatches(c, b, challenge) {
		return identity.ForbiddenError{}
	}
	s, _ := c.Bindings()
	// A new OAuth continuation must bind the exact original credential.
	if !s.OAuthCredential.Valid() {
		return identity.ForbiddenError{}
	}
	if err := RequireOAuthChallengeFactors(ctx, w, owner, command, challenge.UserID, challenge.FactorVersion, s.AllowedMethods); err != nil {
		return err
	}
	origin, err := terminalOAuthMFASignin(ctx, w, b.TenantID, s.OAuthCommandID)
	if err != nil {
		return err
	}
	// The row's origin is the signin command, so recovery, completion and
	// erasure follow the original provider signin, never this challenge.
	return persistContinuation(ctx, w, c, identity.CommandBinding{TenantID: b.TenantID, CommandID: s.OAuthCommandID, OperationID: origin.purpose}, origin.fingerprint, origin.generation)
}

func oauthContinuationMatches(c mfa.PartialAuthContinuation, b identity.CommandBinding, challenge kernel.MFAContinuationPlan) bool {
	s, err := c.Bindings()
	if err != nil || s.OAuthCommandID == "" || string(s.OAuthCommandID) != b.RecordID || s.OAuthCommandID == b.CommandID || s.PasskeyCommandID != "" || s.VerificationCommandID != "" {
		return false
	}
	digest, err := c.ScopeDigest()
	return err == nil && s.State == mfa.Pending && s.Version == 1 && s.ID == mfa.ContinuationID(challenge.ID) && s.SubjectID == identity.SubjectID(challenge.UserID) &&
		s.TenantID == b.TenantID && string(s.SourcePreAuthID) == b.AnonymousFlowID && string(s.PrimaryProofID) == string(s.OAuthCommandID) && digest == challenge.ScopeDigest &&
		s.PolicyVersion == challenge.PolicyVersion && s.FactorVersion == challenge.FactorVersion && s.IssuedAt.Equal(challenge.IssuedAt) && s.ExpiresAt.Equal(challenge.ExpiresAt)
}

// RequireOAuthChallengeFactors locks the user's enrolled factor generation
// for the OAuth MFA challenge and requires a confirmed primary factor among
// the continuation's selected methods: TOTP, an OTP channel on its owned
// verified identifier, or a security key. A recovery code alone is not
// enrollment. Supply the methods from the authenticated continuation, never
// from request input. No method, proof or session is issued here.
func RequireOAuthChallengeFactors(ctx context.Context, w kernel.Work, owner kernel.OAuthMFAChallengeContributor, command identity.Command, user identity.UserID, version uint64, methods []string) error {
	if ctx == nil || owner == nil || version == 0 || len(methods) == 0 || len(methods) > 4 {
		return invalidAuthority()
	}
	for i, method := range methods {
		if method != "totp" && method != "otp" && method != "recovery-code" && method != "security-key" || slices.Contains(methods[:i], method) {
			return invalidAuthority()
		}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	spec, ok := command.Feature()
	b, feature, life, err := w.FeatureScope(owner)
	op := kernel.OAuthMFAChallengeOperation()
	if err != nil || !ok || feature.Operation != op || feature.Contributor != kernel.OAuthMFAChallengeDescriptor() || b.ValidateFor(op) != nil || spec.Binding != b ||
		spec.Operation != op || b.UserID != "" || b.AnonymousFlowID == "" || life != (kernel.LifecyclePlan{EventType: "mfa.challenge.created.v1", AfterVersion: 1}) || b.RecordID == string(b.CommandID) {
		return invalidAuthority()
	}
	state, err := readFactorAuthority(ctx, w, b, user, version)
	if err != nil {
		return err
	}
	if state.RequireEmailRecovery(b.TenantID, user) == nil {
		return identity.ForbiddenError{}
	}
	queries := map[string]string{
		"totp":         `SELECT factor_id ` + oauthEligibleTOTPFactor + ` LIMIT 1`,
		"otp":          `SELECT f.factor_id ` + oauthEligibleOTPFactor + ` LIMIT 1 FOR SHARE OF f,i`,
		"security-key": `SELECT factor_id FROM identity_mfa.security_key_factors WHERE tenant_id=$1 AND user_id=$2 ORDER BY factor_id LIMIT 1 FOR SHARE`,
	}
	found := false
	for _, method := range []string{"totp", "otp", "security-key"} {
		if !slices.Contains(methods, method) {
			continue
		}
		present, err := passwordSigninFactorPresent(ctx, w, queries[method], b.TenantID, user)
		if err != nil {
			return err
		}
		found = found || present
	}
	if !found {
		return identity.ForbiddenError{}
	}
	return identity.CallerCause(ctx)
}

// continuationOrigin is a committed origin command's journal identity.
type continuationOrigin struct {
	purpose     string
	fingerprint [32]byte
	generation  uint64
}

// terminalOAuthMFASignin reads the identity.oauth.callback command that ended
// with its sealed refusal output retained, and its claim fingerprint, sharing
// both so neither can change before this Work commits. A missing, pending,
// committed, otherwise terminal or foreign command denies. Only the native
// owner can open the retained output; this read does not authenticate it.
func terminalOAuthMFASignin(ctx context.Context, w kernel.Work, tenant identity.TenantID, id identity.CommandID) (continuationOrigin, error) {
	raw, err := base64.RawURLEncoding.DecodeString(string(id))
	if err != nil || len(raw) != 16 {
		return continuationOrigin{}, invalidAuthority()
	}
	rows, err := w.Query(ctx, `SELECT k.fingerprint,j.generation::text FROM identity.commands j
JOIN identity.identity_command_id_claims k ON k.command_id=j.command_id AND k.tenant_id=j.tenant_id AND k.purpose=j.purpose
WHERE j.tenant_id=$1 AND j.purpose=$2 AND j.command_id=$3 AND j.state='aborted' AND j.terminal_class='denied'
AND j.preparation_ciphertext IS NOT NULL AND j.preparation_ciphertext_generation=j.generation FOR SHARE OF j,k`, string(tenant), oauthSigninPurpose, raw)
	if err != nil {
		return continuationOrigin{}, identity.UnavailableError{}
	}
	defer rows.Close()
	var fingerprint []byte
	var generation string
	if !rows.Next() {
		if err := identity.CallerCause(ctx); err != nil {
			return continuationOrigin{}, err
		}
		if rows.Err() != nil {
			return continuationOrigin{}, identity.UnavailableError{}
		}
		return continuationOrigin{}, identity.ForbiddenError{}
	}
	if rows.Scan(&fingerprint, &generation) != nil || rows.Next() || rows.Err() != nil || len(fingerprint) != 32 {
		return continuationOrigin{}, identity.UnavailableError{}
	}
	n, err := strconv.ParseUint(generation, 10, 64)
	if err != nil || n == 0 {
		return continuationOrigin{}, identity.UnavailableError{}
	}
	origin := continuationOrigin{purpose: oauthSigninPurpose, generation: n}
	copy(origin.fingerprint[:], fingerprint)
	return origin, identity.CallerCause(ctx)
}

// RecoverOAuthContinuation compares retained MFA-owned evidence with the
// exact registered identity.oauth.mfa-challenge owner's original challenge in
// recovery Work. The row is found by the challenge's continuation ID, because
// its origin is the earlier signin command. It grants no factor, session or
// disclosure. Completed, revoked and expired challenges keep their original
// commitment evidence; recovery never resets state, attempts or expiry.
// Missing evidence votes only for this participant's noncommit; conflicting
// or corrupt evidence stays Unknown. No pool, transaction or rows are retained.
func RecoverOAuthContinuation(ctx context.Context, w kernel.RecoveryWork, owner kernel.OAuthMFAChallengeContributor) (kernel.RecoveryStatus, error) {
	if ctx == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	challenge, err := w.OAuthMFAChallenge(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	b, _, _, err := w.FeatureScope(owner)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	return recoverOAuthContinuation(ctx, recoveryWorkStore(w.Query, nil).sql.query, b, challenge)
}

func recoverOAuthContinuation(ctx context.Context, query func(context.Context, string, []any, ...any) error, b identity.CommandBinding, challenge kernel.MFAContinuationPlan) (kernel.RecoveryStatus, error) {
	if ctx == nil || query == nil {
		return kernel.RecoveryUnknown, invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	var user, source string
	var origin, digest, wire []byte
	var attempts uint32
	var issued, expires time.Time
	var original bool
	err := query(ctx, `SELECT c.user_id,c.source_preauth_id,c.origin_command_id,c.scope_digest,c.original_scope,c.max_attempts,c.issued_at,c.expires_at,
COALESCE(c.origin_fingerprint=k.fingerprint AND c.origin_generation<=j.generation,false)
FROM identity_mfa.continuations c
LEFT JOIN identity.identity_command_id_claims k ON k.command_id=c.origin_command_id AND k.tenant_id=c.tenant_id AND k.purpose=c.origin_purpose
LEFT JOIN identity.commands j ON j.command_id=c.origin_command_id AND j.tenant_id=c.tenant_id AND j.purpose=c.origin_purpose
WHERE c.tenant_id=$1 AND c.continuation_id=$2 AND c.origin_purpose='identity.oauth.callback'`, []any{string(b.TenantID), string(challenge.ID)}, &user, &source, &origin, &digest, &wire, &attempts, &issued, &expires, &original)
	defer clear(wire)
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return kernel.RecoveryUnknown, cause
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return kernel.RecoveryNotCommitted, nil
		}
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if !original || user != string(challenge.UserID) || !bytes.Equal(digest, challenge.ScopeDigest[:]) || !issued.Equal(challenge.IssuedAt) || !expires.Equal(challenge.ExpiresAt) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	c, err := decodeContinuationScope(wire, challenge.ScopeDigest, mfa.Pending, 1, attempts)
	if err != nil || !oauthContinuationMatches(c, b, challenge) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	s, _ := c.Bindings()
	if source != string(s.SourcePreAuthID) || base64.RawURLEncoding.EncodeToString(origin) != string(s.OAuthCommandID) {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return kernel.RecoveryUnknown, err
	}
	return kernel.RecoveryCommitted, nil
}

// completableOAuthSpec reports whether a continuation can complete: an OAuth
// origin must bind the exact original provider credential. A continuation
// stored before the binding still decodes (and is erased by anonymization)
// but never completes.
func completableOAuthSpec(s mfa.ContinuationSpec) bool {
	return s.OAuthCommandID == "" || s.OAuthCredential.Valid()
}

func requireCompletableOAuthScope(c mfa.PartialAuthContinuation) error {
	s, err := c.Bindings()
	if err != nil || !completableOAuthSpec(s) {
		return identity.ForbiddenError{}
	}
	return nil
}

// oauthEligibleTOTPFactor and oauthEligibleOTPFactor select, for tenant $1 and
// user $2, the factors an OAuth MFA challenge may be completed with. The
// challenge commit fence and ReadOAuthSigninCompletableMethods share them, so
// a signin never seals a continuation that its challenge then refuses. An OTP
// factor needs its delivery identifier still verified at the versions it was
// confirmed against, on its channel's kind.
const (
	oauthEligibleTOTPFactor = `FROM identity_mfa.totp_factors WHERE tenant_id=$1 AND user_id=$2 AND state=2 AND confirmed_at IS NOT NULL AND encrypted_secret IS NOT NULL`
	oauthEligibleOTPFactor  = `FROM identity_mfa.otp_factors f
JOIN identity.identifiers i ON i.tenant_id=f.tenant_id AND i.user_id=f.user_id AND i.identifier_id=f.identifier_id
WHERE f.tenant_id=$1 AND f.user_id=$2 AND f.state=2 AND f.confirmed_at IS NOT NULL
AND i.verified AND i.verification_state=2 AND i.verified_at IS NOT NULL
AND i.version=f.identifier_version AND i.verification_version=f.verification_version
AND ((f.channel='email' AND i.kind='email') OR (f.channel='sms' AND i.kind='phone'))`
)
