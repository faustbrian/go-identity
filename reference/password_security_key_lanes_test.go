package reference

import (
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// Every security-key lane borrows the password owner's flow keys, session
// storage, profile and admission policy, so a lane composed with any other
// custody is refused.
func TestRequireBorrowedPasswordFlow(t *testing.T) {
	key, err := session.NewDigestKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, err := session.NewDigestKey(2, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	policy, otherPolicy := &kernel.CommandQueryPolicy{PolicyVersion: 9}, &kernel.CommandQueryPolicy{PolicyVersion: 9}
	base := passwordpg.SigninConfig{FlowKeys: []session.DigestKey{key}, Session: sessionpg.Config{Schema: "session_store", MaximumDuration: 1}, Profile: sessionpg.IdentifierAdmissionConfig{Audience: "reference"}}
	base.Coordinator.AdmissionPolicy = policy
	if err := requireBorrowedPasswordFlow(base, base); err != nil {
		t.Fatal("the password owner's own custody was refused", err)
	}
	for name, change := range map[string]func(*passwordpg.SigninConfig){
		"flow keys": func(c *passwordpg.SigninConfig) { c.FlowKeys = []session.DigestKey{other} },
		"session":   func(c *passwordpg.SigninConfig) { c.Session.Schema = "other_store" },
		"profile":   func(c *passwordpg.SigninConfig) { c.Profile.Audience = "other" },
		"admission": func(c *passwordpg.SigninConfig) { c.Coordinator.AdmissionPolicy = otherPolicy },
	} {
		lane := base
		change(&lane)
		if requireBorrowedPasswordFlow(base, lane) == nil {
			t.Fatal("a lane with different", name, "was admitted")
		}
	}
	if requireBorrowedPasswordFlow(passwordpg.SigninConfig{}, passwordpg.SigninConfig{}) == nil {
		t.Fatal("a lane without an admission policy was admitted")
	}
}
