package mfapostgres

import (
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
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
	for _, factor := range []string{"not-a-factor", string(id)} {
		if _, err := LockSecurityKeyCompletion(t.Context(), kernel.Work{}, nil, identity.Command{}, factor, webauthn.AssertionTransition{}, nil); err == nil {
			t.Fatal("invalid completion input locked state")
		}
	}
	if err := SpendSecurityKeyOptionsAttempt(t.Context(), kernel.Work{}, nil, identity.Command{}, kernel.MFACompletionPlan{}); err == nil {
		t.Fatal("zero options attempt spent")
	}
	if got := fmt.Sprint(SecurityKeyCompletionFactor{FactorID: string(id), CredentialID: []byte("secret-credential")}); strings.Contains(got, string(id)) || strings.Contains(got, "secret") {
		t.Fatal("completion factor leaked correlation", got)
	}
}
