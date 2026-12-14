package password

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// KeyedOAuthFirstPasswordRequest is the passive adapter-neutral input for one
// original OAuth first-password submission. Session is the original browser
// bearer, CSRFToken its synchronizer, and Proof the original action-bound
// reauthentication proof; none establishes current authority by being carried.
// TenantID, UserID, Caller, Origin and Network require trusted provenance.
// IdempotencyKey and all original inputs remain unchanged across exact retries;
// no caller command ID, replacement proof or refreshed timestamp is supplied.
//
// Inputs are borrowed, never normalized, copied, destroyed or retained by this
// carrier. The caller destroys Password after the call and must not mutate
// borrowed inputs concurrently. This type performs no validation, authentication,
// screening, proof consumption or recovery. Native owners independently enforce
// original source, action, current authority, origin/CSRF, HIBP and password
// policy, and coordinate durable effects. Explicit field projections remain
// sensitive; do not log them or wrap this input in private diagnostic carriers.
type KeyedOAuthFirstPasswordRequest struct {
	TenantID        identity.TenantID
	UserID          identity.UserID
	Session         bearer.BearerCredential
	CSRFToken       session.CSRFToken
	Proof           auth.ReauthenticationProof
	Password        primitive.Secret
	Caller          authorization.DecisionContext
	Origin, Network string
	IdempotencyKey  identity.IdempotencyKey
}

// Format withholds the entire original request for every diagnostic verb.
func (KeyedOAuthFirstPasswordRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "password.KeyedOAuthFirstPasswordRequest(redacted)")
}

// MarshalJSON denies implicit export of borrowed input and credential custody.
func (KeyedOAuthFirstPasswordRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// MarshalText denies implicit text and map-key export of borrowed custody.
func (KeyedOAuthFirstPasswordRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// LogValue exposes only a fixed whole-request redaction marker.
func (KeyedOAuthFirstPasswordRequest) LogValue() slog.Value {
	return slog.StringValue("password.KeyedOAuthFirstPasswordRequest(redacted)")
}

// OAuthFirstPasswordResult retains original command durability metadata, not
// current password, session or recovery authority. Outcome zero means no
// authoritative observation, never proof of rollback. CredentialVersion is one
// only for an error-free known committed first-password receipt. No password,
// verifier, bearer, CSRF token or reauthentication proof belongs in this result.
type OAuthFirstPasswordResult struct {
	CommandID         identity.CommandID
	Outcome           identity.CommitOutcome
	CredentialVersion uint64
}

// KeyedOAuthFirstPasswordService is the passive platform workflow port for
// selected adapters. This package supplies no implementation or persistence
// dependency. Implementations honor bounded caller contexts and original
// evidence lifetimes, support concurrent calls with independently owned borrowed
// secrets, and retain native authorization, screening, atomicity and redacted
// error/commit-ambiguity semantics. Exact retries select original history;
// changed input under the same key conflicts before repeated password/proof work.
// Recover accepts only the original scoped query and current trusted caller,
// never secrets or replacement authority, and returns metadata without issuance.
// No resource ownership transfers through either method.
type KeyedOAuthFirstPasswordService interface {
	Set(context.Context, KeyedOAuthFirstPasswordRequest) (OAuthFirstPasswordResult, error)
	Recover(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (OAuthFirstPasswordResult, error)
}
