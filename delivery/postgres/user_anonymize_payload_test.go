package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestQueuedPayloadUsesOriginalAccountBinding(t *testing.T) {
	binding := payloadBinding{
		Deployment: "primary",
		Command:    identity.CommandBinding{TenantID: "tenant-a", UserID: "acct-a"},
		Intent:     kernel.DeliveryIntentPlan{EffectID: "effect-a", SubjectID: "legacy-subject"},
	}

	if !matchesQueuedPayloadOwner(binding, "primary", "tenant-a", "acct-a", "effect-a") {
		t.Fatal("original account did not own its legacy-labelled effect")
	}
	if matchesQueuedPayloadOwner(binding, "primary", "tenant-a", "legacy-subject", "effect-a") {
		t.Fatal("legacy label was treated as the original account")
	}
	if matchesQueuedPayloadOwner(binding, "primary", "tenant-b", "acct-a", "effect-a") {
		t.Fatal("separate tenant owned the original account's effect")
	}
	if matchesQueuedPayloadOwner(binding, "secondary", "tenant-a", "acct-a", "effect-a") {
		t.Fatal("separate deployment owned the original account's effect")
	}
	if matchesQueuedPayloadOwner(binding, "primary", "tenant-a", "acct-a", "effect-b") {
		t.Fatal("separate effect matched the original binding")
	}

	binding.Command.UserID = ""
	binding.Command.AnonymousFlowID = "acct-a"
	binding.Intent.SubjectID = "acct-a"
	if matchesQueuedPayloadOwner(binding, "primary", "tenant-a", "acct-a", "effect-a") {
		t.Fatal("an anonymous flow was treated as an account")
	}
}
