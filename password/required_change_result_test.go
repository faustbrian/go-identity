package password_test

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

func TestRequiredPasswordChangeResultCannotCarryOrdinaryOrMFAAuthority(t *testing.T) {
	recovery := signinRecovery(t, true)
	q, _, _ := recovery.Bindings()
	id, _ := identity.NewCommandID()
	r := password.SigninResult{State: auth.SignInStateChallengeRequired, Recovery: recovery, Issuance: session.IssueResult{CommandID: q.CommandID, CommitOutcome: identity.CommitOutcomeCommitted}, RequiredChange: password.RequiredPasswordChangeResult{ID: id, ExpiresAt: time.Now().UTC().Truncate(time.Second).Add(time.Minute)}}
	if err := r.Validate(); err != nil {
		t.Fatal("distinct required-change result rejected", err)
	}
	for name, edit := range map[string]func(*password.SigninResult){
		"MFA continuation": func(r *password.SigninResult) {
			r.Challenge = password.MFAChallengeResult{ID: id, Method: "totp", ExpiresAt: r.RequiredChange.ExpiresAt}
		},
		"session":       func(r *password.SigninResult) { r.SessionID = "not-a-change-only-result" },
		"authenticated": func(r *password.SigninResult) { r.State = auth.SignInStateAuthenticated },
		"unknown":       func(r *password.SigninResult) { r.Issuance.CommitOutcome = identity.CommitOutcomeUnknown },
		"cookie":        func(r *password.SigninResult) { r.Issuance.Cookie.Name = "session" },
		"expired shape": func(r *password.SigninResult) { r.RequiredChange.ExpiresAt = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			broken := r
			edit(&broken)
			if err := broken.Validate(); err == nil {
				t.Fatal("change-only result carried mixed or noncommitted authority")
			}
		})
	}
}
