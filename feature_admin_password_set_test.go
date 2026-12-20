package identity_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestAdminPasswordSetCustodyIsDistinctAndExact(t *testing.T) {
	s := passwordHashFeatureSpec()
	s.Operation = identity.AdminPasswordSetOperation()
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	s.Binding.ActorID = "administrator"
	hash := "$synthetic-only$admin-private-verifier"
	c, err := identity.NewFeatureAdminPasswordSetCommand(s, hash)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := c.AdminPasswordSetHash()
	if !ok || got != hash {
		t.Fatal("original verifier lost")
	}
	metadata, ok := c.AdminPasswordSetFeature()
	if !ok || metadata.Binding != s.Binding {
		t.Fatal("admin/target scope lost")
	}
	for _, accessor := range []func() (identity.FeatureCommandSpec, bool){c.Feature, c.PasswordHashFeature, c.PasswordChangeFeature, c.PasswordResetFeature} {
		if _, ok := accessor(); ok {
			t.Fatal("admin custody entered a legacy transition")
		}
	}
	if _, ok := c.PasswordHash(); ok {
		t.Fatal("admin verifier entered self-change custody")
	}
	if strings.Contains(fmt.Sprintf("%#v", c), hash) {
		t.Fatal("diagnostics disclosed verifier")
	}
	if _, err := json.Marshal(c); err == nil {
		t.Fatal("admin command serialized")
	}
	for _, mutate := range []func(*identity.FeatureCommandSpec){
		func(s *identity.FeatureCommandSpec) { s.Operation = passwordHashFeatureSpec().Operation },
		func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = "" },
		func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "" },
	} {
		copy := s
		mutate(&copy)
		if _, err := identity.NewFeatureAdminPasswordSetCommand(copy, hash); err == nil {
			t.Fatal("invalid administrative scope admitted")
		}
	}
	for _, hash := range []string{"", "has space", strings.Repeat("x", 16385)} {
		if _, err := identity.NewFeatureAdminPasswordSetCommand(s, hash); err == nil {
			t.Fatal("invalid verifier transport admitted")
		}
	}
}
