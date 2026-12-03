package risk

import (
	"bytes"
	"errors"
	"testing"
)

func TestSessionAccountSetCommandsUseDistinctProtectedCounters(t *testing.T) {
	policy := testPolicy(t)
	key, err := NewCounterDigestKey(7, bytes.Repeat([]byte{0x31}, 32))
	if err != nil {
		t.Fatal(err)
	}
	counters, err := NewCommandCounterPolicy(CommandCounterPolicyConfig{Policy: policy, Keys: []CounterDigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	subject := Subject{Actor: "actor", Resource: "browser-container", Network: "192.0.2.1"}
	selection := testContext()
	selection.Operation = "identity.session.select-active"
	enrollment := selection
	enrollment.Operation = "identity.session.container-enroll"
	for _, scope := range []Context{selection, enrollment} {
		admission, err := policy.Admit(scope.Operation)
		if err != nil || admission.Profile.Class != Privileged || admission.Profile.Phase != ReserveWithCommand {
			t.Fatalf("account-set command %s has no protected counter policy: %v", scope.Operation, err)
		}
		if _, err := policy.Admit(scope.Operation + ".extra"); !errors.Is(err, ErrInvalidAction) {
			t.Fatalf("unknown account-set action %s entered the catalog", scope.Operation)
		}
	}
	selected, err := counters.Prepare(selection, subject, selection.Now)
	if err != nil || counters.Validate(selected, selection, subject, selection.Now) != nil {
		t.Fatal("could not reserve exact selection counters", err)
	}
	enrolled, err := counters.Prepare(enrollment, subject, enrollment.Now)
	if err != nil || counters.Validate(enrolled, enrollment, subject, enrollment.Now) != nil {
		t.Fatal("could not reserve exact enrollment counters", err)
	}
	if selected.Bindings().Fingerprint == enrolled.Bindings().Fingerprint || counters.Validate(selected, enrollment, subject, enrollment.Now) == nil {
		t.Fatal("enrollment accepted selection counters")
	}
	wrong := subject
	wrong.Resource = "another-container"
	if counters.Validate(selected, selection, wrong, selection.Now) == nil {
		t.Fatal("selection counters accepted another container")
	}
}
