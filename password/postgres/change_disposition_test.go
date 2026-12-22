package passwordpostgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// The request selects its disposition; trusted startup policy is only a
// minimum. A weaker selection is a policy denial, never a silent upgrade.
func TestPasswordChangeRequestedDispositionHonorsStartupMinimum(t *testing.T) {
	preserve, other, all := sessionpg.PasswordChangePreserveSessions, sessionpg.PasswordChangeRevokeOtherSessions, sessionpg.PasswordChangeRevokeAllSessions
	for _, c := range []struct {
		minimum, requested sessionpg.PasswordChangeSessionDisposition
		allowed            bool
	}{
		{preserve, preserve, true}, {preserve, other, true}, {preserve, all, true},
		{other, preserve, false}, {other, other, true}, {other, all, true},
		{all, preserve, false}, {all, other, false}, {all, all, true},
	} {
		got, err := passwordChangeRequestedDisposition(c.minimum, c.requested)
		if c.allowed && (err != nil || got != c.requested) {
			t.Fatal("permitted disposition changed or denied", c.minimum, c.requested, err)
		}
		var denied identity.ForbiddenError
		if !c.allowed && !errors.As(err, &denied) {
			t.Fatal("weaker disposition admitted or misclassified", c.minimum, c.requested, err)
		}
	}
	for _, invalid := range []sessionpg.PasswordChangeSessionDisposition{0, 4, 255} {
		if _, err := passwordChangeRequestedDisposition(preserve, invalid); err == nil {
			t.Fatal("unknown disposition admitted", invalid)
		}
	}
}

func TestPasswordChangePortableRevokePolicyMapsExactly(t *testing.T) {
	for policy, want := range map[session.RevokePolicy]sessionpg.PasswordChangeSessionDisposition{
		session.NewPreserveSessionsPolicy(): sessionpg.PasswordChangePreserveSessions,
		session.NewRevokeOtherPolicy():      sessionpg.PasswordChangeRevokeOtherSessions,
		session.NewRevokeAllPolicy():        sessionpg.PasswordChangeRevokeAllSessions,
	} {
		if got, err := passwordChangeDisposition(policy); err != nil || got != want {
			t.Fatal("portable policy mapping changed", want, got, err)
		}
	}
	if _, err := passwordChangeDisposition(session.RevokePolicy{}); err == nil {
		t.Fatal("zero portable policy mapped to a disposition")
	}
}
