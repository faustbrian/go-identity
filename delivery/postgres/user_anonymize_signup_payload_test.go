package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestQueuedSignupPayloadRequiresOriginalRegistrationBinding(t *testing.T) {
	const deployment = "native"
	const tenant identity.TenantID = "signup-tenant"
	const command identity.CommandID = "AQIDBAUGBwgJCgsMDQ4PEA"
	const effect = "signup-effect"
	registered := payloadBinding{
		Deployment: deployment,
		Command: identity.CommandBinding{
			CommandID: command, TenantID: tenant, OperationID: "identity.password.signup", AnonymousFlowID: "signup-flow",
		},
		Intent: kernel.DeliveryIntentPlan{
			EffectID: effect, Purpose: "identity.email.verification-request", SubjectID: "signup-flow",
		},
	}
	if !matchesSignupPayloadOwner(registered, deployment, tenant, command, effect) {
		t.Fatal("original anonymous verification message was not recognized")
	}
	for _, other := range []struct {
		name  string
		alter func(*payloadBinding)
	}{
		{"other deployment", func(b *payloadBinding) { b.Deployment = "secondary" }},
		{"other tenant", func(b *payloadBinding) { b.Command.TenantID = "other-tenant" }},
		{"other signup", func(b *payloadBinding) { b.Command.CommandID = "AgIDBAUGBwgJCgsMDQ4PEA" }},
		{"other workflow", func(b *payloadBinding) { b.Command.OperationID = "identity.username.signup" }},
		{"other message", func(b *payloadBinding) { b.Intent.Purpose = "identity.password.reset-request" }},
		{"other effect", func(b *payloadBinding) { b.Intent.EffectID = "other-effect" }},
		{"other index", func(b *payloadBinding) { b.Intent.EffectIndex = 1 }},
		{"other recipient scope", func(b *payloadBinding) { b.Intent.SubjectID = "other-flow" }},
		{"different custody profile", func(b *payloadBinding) {
			b.Command.UserID, b.Command.AnonymousFlowID = "signup-user", ""
			b.Intent.SubjectID = "signup-user"
		}},
	} {
		t.Run(other.name, func(t *testing.T) {
			binding := registered
			other.alter(&binding)
			if matchesSignupPayloadOwner(binding, deployment, tenant, command, effect) {
				t.Fatal("different delivery was attributed to the original registration")
			}
		})
	}
}
