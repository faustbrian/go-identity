package password

import (
	"context"
	"fmt"
	"log/slog"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

// KeyedAdminPasswordSetRequest is borrowed input for one exact administrative
// password replacement. TenantID, Caller, Origin and Network require trusted
// transport provenance; the native owner authenticates Session/TOTP/CSRF and
// independently authorizes TargetSubjectID. It freezes target predecessors on
// original key preparation, never asks callers to invent authority versions.
// IdempotencyKey and all inputs remain unchanged across exact retries. No caller
// command ID is accepted. ForceChange must be explicitly false for this selected
// profile; SessionDisposition must select revoke-all and Reason is 1..1024 UTF8
// bytes. No validation, authority, normalization, mutation or IO follows from
// constructing this carrier. Destroy NewPassword after the bounded call.
type KeyedAdminPasswordSetRequest struct {
	TenantID           identity.TenantID
	TargetSubjectID    identity.SubjectID
	Session            bearer.BearerCredential
	CSRFToken          session.CSRFToken
	NewPassword        primitive.Secret
	ForceChange        bool
	SessionDisposition session.RevokePolicy
	Reason             string
	IdempotencyKey     identity.IdempotencyKey
	Caller             authorization.DecisionContext
	Origin, Network    string
}

func (KeyedAdminPasswordSetRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("password.KeyedAdminPasswordSetRequest(redacted)"))
}
func (KeyedAdminPasswordSetRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (KeyedAdminPasswordSetRequest) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (KeyedAdminPasswordSetRequest) LogValue() slog.Value {
	return slog.StringValue("password.KeyedAdminPasswordSetRequest(redacted)")
}

// AdminPasswordSetResult is original durability metadata, never a password,
// verifier, session or renewed proof. The native owner supplies SessionRevocation
// from its authoritative original outcome; zero values establish no result.
type AdminPasswordSetResult struct {
	CommandID         identity.CommandID
	Outcome           identity.CommitOutcome
	CredentialVersion uint64
	SessionRevocation session.RevocationResult
}

// KeyedAdminPasswordSetService owns exact-key correlation around the existing
// native command. Every call, including receipt-only retry, freshly admits the
// current administrator before invoking optional HTTP quota admission once.
// Admission is synchronous, must not be retained and grants no password authority.
// Set uses no HTTP quota callback. Recover is scoped metadata-only and never
// accepts a password or replacement proof. Dependencies remain borrowed; calls
// support cancellation and concurrent independently owned input custody.
type KeyedAdminPasswordSetService interface {
	Set(context.Context, KeyedAdminPasswordSetRequest) (AdminPasswordSetResult, error)
	SetWithAdmission(context.Context, KeyedAdminPasswordSetRequest, func(context.Context, identity.UserID) error) (AdminPasswordSetResult, error)
	Recover(context.Context, identity.RecoveryQuery, authorization.DecisionContext) (AdminPasswordSetResult, error)
}
