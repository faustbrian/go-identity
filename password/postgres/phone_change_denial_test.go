package passwordpostgres

import (
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

// The keyed action primary reports a genuine CSRF mismatch definitely, while
// every existing Prepare caller keeps its ForbiddenError.
func TestActionPrimaryKeyedPreparationDeniesDefinitely(t *testing.T) {
	source := &ReauthenticationService{}
	source.c.Repository.MaximumDuration = time.Second
	s := &ActionPrimarySource{primary: &EmailPrimarySource{source: source, validator: &auth.AuthorityAuthenticator{}, action: true, config: EmailPrimaryConfig{Action: "identity.phone.send-verification", Transport: session.CredentialCookie}}}
	request := ActionPrimaryRequest{TenantID: "tenant", CommandID: "AwMDAwMDAwMDAwMDAwMDAw", RecordID: "BAQEBAQEBAQEBAQEBAQEBA",
		Caller: authorization.DecisionContext{Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user"}}}}
	if _, err := s.prepareKeyed(t.Context(), request); err != (identity.ProofDeniedError{}) {
		t.Fatal("keyed action CSRF mismatch was not a definite denial", err)
	}
	if _, err := s.Prepare(t.Context(), request); err != (identity.ForbiddenError{}) {
		t.Fatal("existing action callers lost their ForbiddenError", err)
	}
}

// A prepared phone-change command for another actor, tenant or kind is a
// definite denial.
func TestKeyedCommandScopeMismatchDenies(t *testing.T) {
	scope := kernel.RequestKeyScope{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser}
	b := identity.CommandBinding{TenantID: "tenant", ActorID: "user", ActorKind: authorization.SubjectUser}
	if err := keyedCommandScopeFailure(b, scope); err != nil {
		t.Fatal("matching command denied", err)
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.ActorID = "other" },
		func(b *identity.CommandBinding) { b.TenantID = "other" },
		func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
	} {
		candidate := b
		mutate(&candidate)
		if err := keyedCommandScopeFailure(candidate, scope); err != (identity.ProofDeniedError{}) {
			t.Fatal("foreign command was not a definite denial", err)
		}
	}
}

// Confirming from anything but the exact original sending session, or for
// another user, is a definite denial.
func TestPhoneUpdateSessionMismatchDenies(t *testing.T) {
	sent := session.SessionSpec{SessionID: "session", Version: 2, UserID: "user"}
	if err := phoneUpdateSessionFailure(sent, sent, "session", "user"); err != nil {
		t.Fatal("original session denied", err)
	}
	for name, c := range map[string]struct {
		current session.SessionSpec
		flow    string
		user    identity.UserID
	}{
		"other session": {session.SessionSpec{SessionID: "other", Version: 2, UserID: "user"}, "session", "user"},
		"other flow":    {sent, "other", "user"},
		"new version":   {session.SessionSpec{SessionID: "session", Version: 3, UserID: "user"}, "session", "user"},
		"other user":    {sent, "session", "other"},
	} {
		if err := phoneUpdateSessionFailure(c.current, sent, c.flow, c.user); err != (identity.ProofDeniedError{}) {
			t.Fatal("session mismatch was not a definite denial", name, err)
		}
	}
}
