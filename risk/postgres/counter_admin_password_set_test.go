package postgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

func TestAdminPasswordSetCountersPreserveDistinctVerifierCustody(t *testing.T) {
	r, err := NewRepository(protectedConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := protectedCommand(t, "tenant").Feature()
	s.Operation = identity.AdminPasswordSetOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	s.Binding.ActorID = "administrator"
	command, err := identity.NewFeatureAdminPasswordSetCommand(s, "synthetic-admin-verifier")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	mapped, plan, err := r.PrepareCommandCounters(command, risk.Subject{User: "subject", Session: "administrator-session", Network: "192.0.2.1"}, now)
	if err != nil {
		t.Fatal("native admin counters rejected", err)
	}
	hash, ok := mapped.AdminPasswordSetHash()
	if !ok || hash != "synthetic-admin-verifier" {
		t.Fatal("admin verifier custody dropped")
	}
	if _, ok := mapped.PasswordHashFeature(); ok {
		t.Fatal("admin mapped to self-change")
	}
	if err := r.ValidateCommandCounters(mapped, plan); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.PrepareCommandCounters(mapped, risk.Subject{}, now); err == nil {
		t.Fatal("counter reservation repeated")
	}
}
