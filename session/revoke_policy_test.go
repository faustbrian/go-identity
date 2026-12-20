package session_test

import (
	"encoding/json"
	"testing"

	"github.com/faustbrian/go-identity/session"
)

func TestRevokeAllPolicyIsExplicitAndZeroInvalid(t *testing.T) {
	var zero session.RevokePolicy
	if _, err := zero.Profile(); err == nil {
		t.Fatal("zero policy silently selected revocation")
	}
	selected := session.NewRevokeAllPolicy()
	if profile, err := selected.Profile(); err != nil || profile != "revoke-all" {
		t.Fatal("explicit complete revocation selection lost", err)
	}
	if _, err := json.Marshal(selected); err == nil {
		t.Fatal("opaque policy serialized ambiguously")
	}
}
