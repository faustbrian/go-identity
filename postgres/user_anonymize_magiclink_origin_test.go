package postgres

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func anonymizeMagicLinkOriginFixture(t *testing.T) (identity.CommandBinding, CommandPlan, MagicLinkDeliveryOrigin) {
	t.Helper()
	binding, _, plan := magicLinkIssuanceFixture(t)
	binding.ActorKind, binding.ActorID = authorization.SubjectServiceAccount, "ingress"
	binding.CorrelationID = string(binding.CommandID)
	plan.CapabilityIssuance.MagicLinkRecipientClass = MagicLinkRecipientClassExisting
	plan.Delivery = deliveryTestPlan()
	plan.Delivery.Intents[0].Purpose = binding.OperationID
	plan.Delivery.Intents[0].SubjectID = binding.AnonymousFlowID
	plan.Delivery.Intents[0].ExpiresAt = plan.CapabilityIssuance.Grants[0].ExpiresAt
	plan.Contributors = append(plan.Contributors, plan.Delivery.Contributor)
	origin := MagicLinkDeliveryOrigin{
		TenantID: binding.TenantID, UserID: plan.CapabilityIssuance.MagicLinkRecipientUserID,
		CommandID: binding.CommandID, CommandFingerprint: [32]byte{1}, CommandGeneration: 7,
		Grant: plan.CapabilityIssuance.Grants[0], EffectID: plan.Delivery.Intents[0].EffectID,
	}
	return binding, plan, origin
}

func TestAnonymizeMagicLinkDeliveryOriginClassifiesFrozenRecipient(t *testing.T) {
	for _, tc := range []struct {
		name       string
		stored     MagicLinkRecipientClass
		acceptance bool
		want       MagicLinkRecipientClass
	}{
		{"explicit existing sign-in", MagicLinkRecipientClassExisting, false, MagicLinkRecipientClassExisting},
		{"explicit existing signup intent", MagicLinkRecipientClassExisting, true, MagicLinkRecipientClassExisting},
		{"explicit prospective signup intent", MagicLinkRecipientClassProspective, true, MagicLinkRecipientClassProspective},
		{"historical sign-in only", MagicLinkRecipientClassUnspecified, false, MagicLinkRecipientClassExisting},
		{"historical signup if allowed", MagicLinkRecipientClassUnspecified, true, MagicLinkRecipientClassUnspecified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding, plan, origin := anonymizeMagicLinkOriginFixture(t)
			plan.CapabilityIssuance.MagicLinkRecipientClass = tc.stored
			plan.MagicLinkRequestAcceptance = tc.acceptance
			wire, err := encodeFeaturePlan(binding, origin.CommandFingerprint, plan)
			if err != nil {
				t.Fatal("freeze native anonymous request", err)
			}
			safe := commandSafeFields(binding, &plan.Feature.Operation)
			got, err := decodeMagicLinkDeliveryRecipientClass(origin, safe, origin.CommandFingerprint[:], wire, origin.CommandGeneration)
			if err != nil || got != tc.want {
				t.Fatalf("frozen recipient classification: got %d, want %d, error %v", got, tc.want, err)
			}
		})
	}
}

func TestAnonymizeMagicLinkDeliveryOriginRequiresExactTypedLocator(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*MagicLinkDeliveryOrigin)
	}{
		{"tenant", func(o *MagicLinkDeliveryOrigin) { o.TenantID = "other-tenant" }},
		{"recipient", func(o *MagicLinkDeliveryOrigin) { o.UserID = "other-user" }},
		{"anonymous flow is not recipient", func(o *MagicLinkDeliveryOrigin) { o.UserID = identity.UserID(o.CommandID) }},
		{"command", func(o *MagicLinkDeliveryOrigin) { o.CommandID = "AQEBAQEBAQEBAQEBAQEBAQ" }},
		{"fingerprint", func(o *MagicLinkDeliveryOrigin) { o.CommandFingerprint[0]++ }},
		{"generation", func(o *MagicLinkDeliveryOrigin) { o.CommandGeneration++ }},
		{"missing generation", func(o *MagicLinkDeliveryOrigin) { o.CommandGeneration = 0 }},
		{"effect", func(o *MagicLinkDeliveryOrigin) { o.EffectID = "other-effect" }},
		{"capability id", func(o *MagicLinkDeliveryOrigin) { o.Grant.CapabilityID = "other-capability" }},
		{"purpose", func(o *MagicLinkDeliveryOrigin) { o.Grant.Purpose = "identity.password.reset-complete" }},
		{"replay digest", func(o *MagicLinkDeliveryOrigin) { o.Grant.ReplayDigest[0]++ }},
		{"replay key version", func(o *MagicLinkDeliveryOrigin) { o.Grant.ReplayKeyVersion++ }},
		{"proof fingerprint", func(o *MagicLinkDeliveryOrigin) { o.Grant.ProofFingerprint[0]++ }},
		{"expiry", func(o *MagicLinkDeliveryOrigin) { o.Grant.ExpiresAt = o.Grant.ExpiresAt.Add(time.Second) }},
		{"max uses", func(o *MagicLinkDeliveryOrigin) { o.Grant.MaxUses++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding, plan, origin := anonymizeMagicLinkOriginFixture(t)
			wire, err := encodeFeaturePlan(binding, origin.CommandFingerprint, plan)
			if err != nil {
				t.Fatal("freeze positive control", err)
			}
			safe := commandSafeFields(binding, &plan.Feature.Operation)
			fingerprint, generation := origin.CommandFingerprint, origin.CommandGeneration
			tc.edit(&origin)
			got, err := decodeMagicLinkDeliveryRecipientClass(origin, safe, fingerprint[:], wire, generation)
			if err == nil || got != MagicLinkRecipientClassUnspecified {
				t.Fatal("mismatched origin returned a recipient class")
			}
		})
	}
}

func TestAnonymizeMagicLinkDeliveryOriginRejectsForeignScopeAndDelivery(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*identity.CommandBinding, *CommandPlan)
	}{
		{"scope tenant", func(b *identity.CommandBinding, _ *CommandPlan) { b.TenantID = "other-tenant" }},
		{"scope command", func(b *identity.CommandBinding, _ *CommandPlan) { b.CommandID = "AQEBAQEBAQEBAQEBAQEBAQ" }},
		{"scope actor", func(b *identity.CommandBinding, _ *CommandPlan) { b.ActorID = "other-ingress" }},
		{"scope policy", func(b *identity.CommandBinding, _ *CommandPlan) { b.PolicyVersion++ }},
		{"scope correlation", func(b *identity.CommandBinding, _ *CommandPlan) { b.CorrelationID = "other-correlation" }},
		{"scope flow", func(b *identity.CommandBinding, _ *CommandPlan) { b.AnonymousFlowID = "other-flow" }},
		{"scope missing flow", func(b *identity.CommandBinding, _ *CommandPlan) { b.AnonymousFlowID = "" }},
		{"scope authenticated", func(b *identity.CommandBinding, _ *CommandPlan) { b.UserID, b.AnonymousFlowID = "existing-user", "" }},
		{"scope feature", func(_ *identity.CommandBinding, p *CommandPlan) { p.Feature.Operation.Owner = "identity/password" }},
		{"missing delivery", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Delivery = nil
			p.Contributors = p.Contributors[:len(p.Contributors)-1]
		}},
		{"missing issuance", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance = nil
			p.Contributors = append(p.Contributors[:len(p.Contributors)-2], p.Delivery.Contributor)
		}},
		{"effect id", func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery.Intents[0].EffectID = "other-effect" }},
		{"effect index", func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery.Intents[0].EffectIndex = 1 }},
		{"effect subject", func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery.Intents[0].SubjectID = "other-flow" }},
		{"account is not effect subject", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Delivery.Intents[0].SubjectID = string(p.CapabilityIssuance.MagicLinkRecipientUserID)
		}},
		{"effect purpose", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Delivery.Intents[0].Purpose = "identity.password.reset-request"
		}},
		{"issued recipient", func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.MagicLinkRecipientUserID = "other-user"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binding, plan, origin := anonymizeMagicLinkOriginFixture(t)
			wire, err := encodeFeaturePlan(binding, origin.CommandFingerprint, plan)
			if err != nil {
				t.Fatal("freeze positive control", err)
			}
			tc.edit(&binding, &plan)
			if !strings.HasPrefix(tc.name, "scope ") {
				wire, err = encodeFeaturePlan(binding, origin.CommandFingerprint, plan)
				if err != nil {
					t.Fatal("freeze distinct canonical history", err)
				}
			}
			safe := commandSafeFields(binding, &plan.Feature.Operation)
			got, err := decodeMagicLinkDeliveryRecipientClass(origin, safe, origin.CommandFingerprint[:], wire, origin.CommandGeneration)
			if err == nil || got != MagicLinkRecipientClassUnspecified {
				t.Fatal("foreign scope or effect returned a recipient class")
			}
		})
	}
}

func TestAnonymizeMagicLinkDeliveryOriginRejectsMalformedHistory(t *testing.T) {
	binding, plan, origin := anonymizeMagicLinkOriginFixture(t)
	wire, err := encodeFeaturePlan(binding, origin.CommandFingerprint, plan)
	if err != nil {
		t.Fatal("freeze positive control", err)
	}
	safe := commandSafeFields(binding, &plan.Feature.Operation)
	for _, tc := range []struct {
		name        string
		safe, fp, p []byte
		generation  uint64
	}{
		{"missing scope", nil, origin.CommandFingerprint[:], wire, origin.CommandGeneration},
		{"truncated scope", safe[:len(safe)-1], origin.CommandFingerprint[:], wire, origin.CommandGeneration},
		{"missing fingerprint", safe, nil, wire, origin.CommandGeneration},
		{"short fingerprint", safe, origin.CommandFingerprint[:31], wire, origin.CommandGeneration},
		{"zero fingerprint", safe, make([]byte, 32), wire, origin.CommandGeneration},
		{"missing plan", safe, origin.CommandFingerprint[:], nil, origin.CommandGeneration},
		{"trailing plan bytes", safe, origin.CommandFingerprint[:], append(bytes.Clone(wire), 0), origin.CommandGeneration},
		{"missing generation", safe, origin.CommandFingerprint[:], wire, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeMagicLinkDeliveryRecipientClass(origin, tc.safe, tc.fp, tc.p, tc.generation)
			if err == nil || got != MagicLinkRecipientClassUnspecified {
				t.Fatal("malformed history returned a recipient class")
			}
		})
	}
	for i := range wire {
		got, err := decodeMagicLinkDeliveryRecipientClass(origin, safe, origin.CommandFingerprint[:], wire[:i], origin.CommandGeneration)
		if err == nil || got != MagicLinkRecipientClassUnspecified {
			t.Fatalf("plan truncated at %d returned a recipient class", i)
		}
	}
}
