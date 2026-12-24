package mfapostgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
)

func TestSecurityKeyReaderRejectsMissingOriginalAuthority(t *testing.T) {
	if _, err := NewSecurityKeyFactorReader(nil, time.Second); err == nil {
		t.Fatal("nil primary pool accepted")
	}
	for _, ctx := range []context.Context{nil, t.Context()} {
		if _, err := (*SecurityKeyFactorReader)(nil).ReadAssertion(ctx, capability.Grant{}, "https://identity.test"); err == nil {
			t.Fatal("zero reader granted security-key custody")
		}
	}
	meta := SecurityKeyFactorMetadata{FactorID: "factor-secret", CredentialID: []byte("credential-secret"), UserHandle: []byte("handle-secret")}
	if _, err := json.Marshal(meta); err == nil {
		t.Fatal("security-key metadata serialized")
	}
	if _, err := meta.MarshalText(); err == nil {
		t.Fatal("security-key metadata text-serialized")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(verb, meta); strings.Contains(got, "secret") || !strings.Contains(got, "redacted") {
			t.Fatal("security-key correlation disclosed through diagnostics", verb)
		}
	}
}
