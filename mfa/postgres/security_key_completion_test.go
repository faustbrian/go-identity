package mfapostgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestSecurityKeyCompletionZeroCannotRecordOrReveal(t *testing.T) {
	var zero LockedSecurityKeyCompletion
	if err := RecordSecurityKeyCompletion(t.Context(), kernel.Work{}, nil, identity.Command{}, zero); err == nil {
		t.Fatal("zero handle recorded a completion")
	}
	if _, factor, primary, err := RequireRecordedSecurityKeyCompletion(t.Context(), kernel.Work{}, nil, identity.Command{}, zero); err == nil || factor.FactorID != "" || primary != "" {
		t.Fatal("zero handle revealed completion projections")
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		factor     string
		credential []byte
	}{{"not-a-factor", []byte("key")}, {string(id), nil}, {string(id), make([]byte, 1024)}} {
		if _, err := LockSecurityKeyCompletion(t.Context(), kernel.Work{}, nil, identity.Command{}, c.factor, c.credential); err == nil {
			t.Fatal("invalid completion input locked state")
		}
	}
}
