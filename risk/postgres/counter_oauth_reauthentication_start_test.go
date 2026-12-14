package postgres

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

func TestOAuthReauthenticationStartCountersRequireOriginalBearer(t *testing.T) {
	cfg := protectedConfig(t)
	selected, err := cfg.CommandCounters.Policy.WithOAuthReauthentication()
	if err != nil {
		t.Fatal(err)
	}
	cfg.CommandCounters.Policy = selected
	r, err := NewRepository(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := protectedCommand(t, "counter-tenant").Feature()
	s.Operation = identitypostgres.OAuthRPReauthenticationStartOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	bearer := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{27}, 32)))
	original, err := identity.NewFeatureSessionCommand(s, bearer)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 14, 1, 0, 0, 0, time.UTC)
	subject := risk.Subject{User: "subject", Session: "original-session", Network: "192.0.2.3"}
	mapped, plan, err := r.PrepareCommandCounters(original, subject, at)
	gotBearer, ok := mapped.SessionToken()
	if err != nil || !ok || gotBearer.Token() != bearer.Token() || r.ValidateCommandCounters(mapped, plan) != nil {
		t.Fatal("original start bearer did not survive exact counter preparation", err)
	}
	spec, _ := mapped.Feature()
	bare, err := identity.NewFeatureCommand(spec)
	if err != nil || r.ValidateCommandCounters(bare, plan) == nil {
		t.Fatal("start counters restored without original bearer", err)
	}
	s.Operation.SchemaID = "foreign-profile"
	s.Binding.SchemaID = s.Operation.SchemaID
	foreign, err := identity.NewFeatureSessionCommand(s, bearer)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = r.PrepareCommandCounters(foreign, subject, at); err == nil {
		t.Fatal("a foreign start schema used the protected original counters")
	}
}
