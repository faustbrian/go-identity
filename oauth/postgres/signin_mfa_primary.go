package postgres

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	"github.com/jackc/pgx/v5"
)

// MFAOAuthPrimary is the authenticated original identity/oauth signin of an
// MFA continuation: its command, user, the exact provider credential it
// verified and the directory epochs it was verified under. It grants nothing;
// the completion owner must fence the credential in Work.
type MFAOAuthPrimary struct {
	CommandID identity.CommandID
	// ChallengeCommandID is the signin's derived MFA challenge, which issued
	// the child and consumed the original browser.
	ChallengeCommandID identity.CommandID
	UserID             identity.UserID
	Authentication     session.AuthenticationMetadata
	Credential         kernel.CredentialAdmission
	GlobalVersion      uint64
	TenantVersion      uint64
}

// Format redacts correlated historical authentication metadata.
func (MFAOAuthPrimary) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthpostgres.MFAOAuthPrimary(redacted)")
}

// MarshalJSON denies implicit primary metadata export.
func (MFAOAuthPrimary) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

// MarshalText denies implicit textual metadata export.
func (MFAOAuthPrimary) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sensitive_configuration"}
}

// LogValue redacts structured primary diagnostics.
func (MFAOAuthPrimary) LogValue() slog.Value {
	return slog.StringValue("oauthpostgres.MFAOAuthPrimary(redacted)")
}

// ReadMFAOAuthPrimary authenticates the exact issued child of this signin's
// OAuth MFA challenge, the committed challenge, the signin's retained
// mfa-required output and the unchanged original browser intent. It reads
// nothing current: the credential and epochs come from the issuer-signed
// continuation scope. The completion owner separately proves cookie
// possession and fences the credential, factor and policy in Work; this read
// cannot consume a factor or issue a session.
func (s *SigninCompletionService) ReadMFAOAuthPrimary(ctx context.Context, proof capability.Proof, continuation mfa.PartialAuthContinuation, flow session.PreAuthTransaction, caller authorization.DecisionContext) (MFAOAuthPrimary, error) {
	deny := func() (MFAOAuthPrimary, error) { return MFAOAuthPrimary{}, identity.ForbiddenError{} }
	if ctx == nil || s == nil || s.start == nil || s.mfa == nil || caller.Validate() != nil {
		return deny()
	}
	ctx, stop := context.WithTimeout(ctx, s.start.config.MaximumDuration)
	defer stop()
	scope, err := continuation.Bindings()
	// A continuation stored before the credential binding cannot name the
	// exact original credential, so it never completes.
	if err != nil || scope.OAuthCommandID == "" || !scope.OAuthCredential.Valid() || caller.Request.Tenant != authorization.TenantID(scope.TenantID) {
		return deny()
	}
	signin := identity.CommandBinding{TenantID: scope.TenantID, CommandID: scope.OAuthCommandID, OperationID: signinCallbackOperation().OperationID}
	grant, origin, _, err := s.mfa.issuer.ReadIssuanceOrigin(ctx, s.start.pool, proof, "identity.mfa.complete")
	if err != nil {
		return MFAOAuthPrimary{}, err
	}
	now, err := s.databaseTime(ctx)
	if err != nil {
		return MFAOAuthPrimary{}, err
	}
	if continuation.Authorize(grant, s.mfa.issuerURL, now) != nil || origin != oauthMFAChallengeCommandID(signin) || continuation.RequirePending(now) != nil {
		return deny()
	}
	f, err := flow.Bindings()
	if err != nil || f.Binding.ID != scope.SourcePreAuthID || f.Binding.Intent.TenantID != scope.TenantID || f.Binding.Intent.Action != signinCallbackOperation().OperationID || f.Binding.Intent.Origin != scope.Origin {
		return deny()
	}
	stored, err := sessionpg.ReadPreAuth(ctx, s.start.pool.Raw(), s.start.config.Session, scope.TenantID, scope.SourcePreAuthID)
	if err != nil {
		return MFAOAuthPrimary{}, err
	}
	original, _ := stored.Bindings()
	supplied, re := f.Binding.Intent.Remember.Bindings()
	kept, oe := original.Binding.Intent.Remember.Bindings()
	wanted, we := scope.RememberPolicy.Bindings()
	if re != nil || oe != nil || we != nil || supplied != kept || wanted != kept {
		return deny()
	}
	f.Binding.Intent.Remember = original.Binding.Intent.Remember
	if f != original {
		return deny()
	}
	// The signin ended with exactly the sealed output this continuation
	// digests, and its derived challenge committed.
	_, wire, found, err := s.signinRetainedOutput(ctx, signin)
	defer clear(wire)
	if err != nil {
		return MFAOAuthPrimary{}, err
	}
	digest := sha256.Sum256(wire)
	if !found || subtle.ConstantTimeCompare(digest[:], scope.PrimaryProofDigest[:]) != 1 {
		return deny()
	}
	committed, err := s.challengeCommitted(ctx, oauthMFAChallengeBinding(signin))
	if err != nil {
		return MFAOAuthPrimary{}, err
	}
	if !committed {
		return deny()
	}
	user := identity.UserID(scope.SubjectID)
	c := scope.OAuthCredential
	// #nosec G101 -- credential kind and owner labels, not credentials.
	credential := kernel.CredentialAdmission{Credential: identity.CredentialRef{ID: c.CredentialID, TenantID: scope.TenantID, UserID: user, Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: c.CredentialVersion}, UserAuthorityVersion: c.UserAuthorityVersion, IdentifierAuthorityVersion: c.IdentifierAuthorityVersion, CredentialAuthorityVersion: c.CredentialAuthorityVersion}
	if credential.Credential.Validate(scope.TenantID, user) != nil {
		return deny()
	}
	authentication := session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: auth.Proof{ID: auth.ProofID(scope.OAuthCommandID), Tenant: string(scope.TenantID), Subject: string(user), Method: "oauth", Assurance: auth.AssuranceSingleFactor, Purpose: session.OAuthMFAPrimaryPurpose, Audience: scope.Audience, IssuedAt: scope.IssuedAt, ExpiresAt: scope.PrimaryProofExpiresAt}, ProofVersion: 1, CredentialID: string(c.CredentialID), CredentialVersion: c.CredentialVersion}
	if authentication.Proof.Validate(auth.ProofUse{Tenant: string(scope.TenantID), Subject: string(user), Purpose: session.OAuthMFAPrimaryPurpose, Audience: s.config.Audience, Now: now}) != nil {
		return deny()
	}
	return MFAOAuthPrimary{CommandID: scope.OAuthCommandID, ChallengeCommandID: origin, UserID: user, Authentication: authentication, Credential: credential, GlobalVersion: c.GlobalAuthorityVersion, TenantVersion: c.TenantAuthorityVersion}, nil
}

func (s *SigninCompletionService) databaseTime(ctx context.Context) (time.Time, error) {
	var now time.Time
	if err := s.start.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return time.Time{}, cause
		}
		return time.Time{}, identity.UnavailableError{}
	}
	return now.UTC(), nil
}

// challengeCommitted reports whether this signin's derived challenge command
// committed; any other journal state is not a live challenge.
func (s *SigninCompletionService) challengeCommitted(ctx context.Context, b identity.CommandBinding) (bool, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(b.CommandID))
	if err != nil || len(raw) != 16 {
		return false, identity.ForbiddenError{}
	}
	var state string
	err = s.start.pool.Raw().QueryRow(ctx, `SELECT state FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(b.TenantID), b.OperationID, raw).Scan(&state)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return false, cause
		}
		return false, identity.UnavailableError{}
	}
	return state == "committed", nil
}
