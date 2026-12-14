package password

import (
	"context"
	"fmt"
	"io"
	"log/slog"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	primitive "github.com/faustbrian/go-password/v2"
)

// KeyedFirstPasswordRequest is the passive adapter-neutral input for one
// original Email OTP first-password submission. Its fields retain the native
// request's exact nominal types and order, without aliasing the native type.
// TenantID, UserID, Caller and Network require trusted provenance; Flow retains
// the original authenticated bearer-only session, not a browser cookie.
// SendCommandID identifies the original committed protected-action OTP issuance.
// IdempotencyKey is stable across exact retries; no caller command ID is supplied.
//
// Password, Code, Flow and caller inputs are borrowed, never normalized, copied,
// destroyed or retained by this carrier. The caller destroys Password after the
// call and must not mutate borrowed inputs concurrently. This type performs no
// validation, authentication, code consumption or recovery. Native owners must
// independently authorize original source and action, enforce HIBP and password
// policy, and coordinate every durable effect. Explicit field projections are
// sensitive; do not log them or put this request in private diagnostic wrappers.
type KeyedFirstPasswordRequest struct {
	TenantID       identity.TenantID
	UserID         identity.UserID
	SendCommandID  identity.CommandID
	Flow           otp.SendFlow
	Code           auth.OneTimeCode
	Password       primitive.Secret
	Caller         authorization.DecisionContext
	Network        string
	IdempotencyKey identity.IdempotencyKey
}

// Format withholds the entire original request for every diagnostic verb.
func (KeyedFirstPasswordRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "password.KeyedFirstPasswordRequest(redacted)")
}

// MarshalJSON denies implicit export of borrowed input and credential custody.
func (KeyedFirstPasswordRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// MarshalText denies implicit text and map-key export of borrowed custody.
func (KeyedFirstPasswordRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}

// LogValue exposes only a fixed whole-request redaction marker.
func (KeyedFirstPasswordRequest) LogValue() slog.Value {
	return slog.StringValue("password.KeyedFirstPasswordRequest(redacted)")
}

// KeyedFirstPasswordResult retains original durability metadata, not current
// password, session or recovery authority. Outcome zero means no authoritative
// observation, never proof of rollback. CredentialVersion is one only for an
// error-free known committed first-password receipt. No password, verifier,
// bearer, code or legacy OTP recovery custody belongs in this result.
type KeyedFirstPasswordResult struct {
	CommandID         identity.CommandID
	Outcome           identity.CommitOutcome
	CredentialVersion uint64
}

// KeyedFirstPasswordService is the passive platform workflow port for selected
// adapters. This package supplies no implementation or persistence dependency.
// Implementations honor bounded caller contexts and original source/evidence
// lifetimes, support concurrent calls with independently owned borrowed secrets,
// and retain native current authorization, screening, atomicity and redacted
// error/commit-ambiguity semantics. Exact retries select original history;
// changed input under the same key conflicts before repeated password/code work.
// Recovery accepts only the original scoped query and current trusted caller,
// never secrets or replacement authority, and returns metadata without issuance.
// No resource ownership transfers through either method.
type KeyedFirstPasswordService interface {
	SetFirstPassword(context.Context, KeyedFirstPasswordRequest) (KeyedFirstPasswordResult, error)
	RecoverFirstPassword(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (KeyedFirstPasswordResult, error)
}
