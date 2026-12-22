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

func TestRevokePolicySelectsEachExplicitDisposition(t *testing.T) {
	for want, selected := range map[string]session.RevokePolicy{
		"preserve":     session.NewPreserveSessionsPolicy(),
		"revoke-other": session.NewRevokeOtherPolicy(),
		"revoke-all":   session.NewRevokeAllPolicy(),
	} {
		if got, err := selected.Profile(); err != nil || got != want {
			t.Fatal("explicit disposition lost", want, got, err)
		}
		parsed, err := session.ParseRevokePolicy(want)
		if err != nil || parsed != selected {
			t.Fatal("canonical disposition did not round-trip", want, err)
		}
	}
	for _, text := range []string{"", "none", "Revoke-All", "revoke-all ", "revoke_other", "all", "preserve\x00"} {
		if _, err := session.ParseRevokePolicy(text); err == nil {
			t.Fatal("non-canonical disposition accepted", text)
		}
	}
}
