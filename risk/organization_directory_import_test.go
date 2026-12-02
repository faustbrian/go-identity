package risk

import (
	"bytes"
	"errors"
	"testing"
)

func TestOrganizationDirectoryImportUsesProtectedCounters(t *testing.T) {
	config := testPolicyConfig()
	config.Profiles[2].RequiredSignals = []string{"velocity"}
	policy, err := NewPolicy(config)
	if err != nil {
		t.Fatal(err)
	}
	c := testContext()
	c.Operation = "identity.organization.directory-import"
	admission, err := policy.Admit(c.Operation)
	if err != nil || admission.Preflight != "" || admission.Profile.Class != Privileged || admission.Profile.Phase != ReserveWithCommand {
		t.Fatal("organization directory import has no protected counter admission", err)
	}
	key, err := NewCounterDigestKey(1, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: policy, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	subject := Subject{Actor: "owner", Resource: "canonical-organization", Network: "192.0.2.1"}
	command, err := counters.Prepare(c, subject, c.Now)
	if err != nil || counters.Validate(command, c, subject, c.Now) != nil || len(command.Bindings().Targets) != 4 {
		t.Fatal("organization import did not bind the exact privileged attempt", err)
	}
	c.Operation = "identity.organization.create"
	if counters.Validate(command, c, subject, c.Now) == nil {
		t.Fatal("ordinary organization creation reused directory-import admission")
	}
	if _, err := policy.Admit("identity.organization.directory-import.recover"); !errors.Is(err, ErrInvalidAction) {
		t.Fatal("unselected recovery alias acquired protected admission", err)
	}
}
