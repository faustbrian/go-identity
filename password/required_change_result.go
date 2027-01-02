package password

import (
	"fmt"
	"log/slog"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// RequiredPasswordChangeResult is committed original change-only custody,
// deliberately separate from MFAChallengeResult and ordinary authentication.
// Only the original successful uncancelled commit may carry reveal-once Proof;
// recovery/replay omit it. ID/expiry alone grant no permission or freshness.
// Completion must consume the exact original capability and browser binding
// with its pending password generation. No session or synchronizer accompanies it.
type RequiredPasswordChangeResult struct {
	ID        identity.CommandID
	Proof     capability.Proof
	ExpiresAt time.Time
}

func (RequiredPasswordChangeResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("password.RequiredPasswordChangeResult(redacted)"))
}
func (RequiredPasswordChangeResult) MarshalJSON() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (RequiredPasswordChangeResult) MarshalText() ([]byte, error) {
	return nil, ErrSensitiveSerialization
}
func (RequiredPasswordChangeResult) LogValue() slog.Value {
	return slog.StringValue("password.RequiredPasswordChangeResult(redacted)")
}

func (r SigninResult) validateRequiredPasswordChangeResult(q identity.RecoveryQuery, hasToken, hasCSRF bool) error {
	i, c := r.Issuance, r.RequiredChange
	_, err := identity.ParseCommandID(string(c.ID))
	if err != nil || c.ID == q.CommandID || q.OperationID != "identity.password.signin" || q.UserID != "" || q.AnonymousFlowID == "" || r.Transport != CookieSignin || r.State != auth.SignInStateChallengeRequired || i.CommitOutcome != identity.CommitOutcomeCommitted || r.SessionID != "" || i.Session != (session.Session{}) || hasToken || hasCSRF || !emptySigninCookie(i.Cookie) || r.Challenge != (MFAChallengeResult{}) || c.ExpiresAt.Location() != time.UTC || c.ExpiresAt.Unix() <= 0 || c.ExpiresAt.UTC().Year() > 9999 || c.ExpiresAt.Nanosecond() != 0 || i.Replayed && c.Proof != (capability.Proof{}) {
		return ErrPasswordWork
	}
	return nil
}
