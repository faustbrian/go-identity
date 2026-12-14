package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestReauthenticationUnconfiguredOwnerCannotStartExchangeOrRecover(t *testing.T) {
	for _, s := range []*ReauthenticationService{nil, {}} {
		if out, err := s.Start(context.Background(), ReauthenticationStartRequest{}); err == nil || out.Authorization.URL() != "" {
			t.Fatal("unconfigured owner started authorization")
		}
		if out, err := s.Callback(context.Background(), ReauthenticationCallbackRequest{}); err == nil || out.Proof != (auth.ReauthenticationProof{}) {
			t.Fatal("unconfigured owner returned callback proof")
		}
		if out, err := s.Recover(context.Background(), identity.RecoveryQuery{}, authorization.DecisionContext{}); err == nil || out.Proof != (auth.ReauthenticationProof{}) {
			t.Fatal("unconfigured owner recovered proof")
		}
		if _, err := s.Reauthentication(context.Background(), "AAAAAAAAAAAAAAAAAAAAAQ"); err == nil {
			t.Fatal("unconfigured owner returned original record")
		}
	}
	if _, err := NewReauthenticationService(nil, ReauthenticationConfig{}); err == nil {
		t.Fatal("nil primary admitted")
	}
}

func TestReauthenticationPublicCustodyIsRedactedAndNotSerializable(t *testing.T) {
	for _, v := range []any{
		ReauthenticationConfig{Issuer: "private-fixture-scope"},
		ReauthenticationStartRequest{Origin: "private-fixture-scope"},
		ReauthenticationStartResult{TransactionID: "private-fixture-scope"},
		ReauthenticationCallbackRequest{Origin: "private-fixture-scope"},
		ReauthenticationResult{Proof: auth.ReauthenticationProof{SessionID: "private-fixture-scope"}},
		&ReauthenticationService{},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			text := fmt.Sprintf(verb, v)
			if !strings.Contains(text, "redacted") || strings.Contains(text, "private-fixture-scope") {
				t.Fatal("public custody formatting exposed original scope")
			}
		}
		if _, err := json.Marshal(v); err == nil {
			t.Fatal("public custody was implicitly serialized")
		}
	}
}
