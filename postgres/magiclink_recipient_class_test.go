package postgres

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"testing"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

func TestMagicLinkRecipientClassUnspecifiedPreservesHistoricalBytes(t *testing.T) {
	b, original, plan := magicLinkIssuanceFixture(t)
	base, err := encodeFeaturePlan(b, [32]byte{1}, original)
	if err != nil {
		t.Fatal(err)
	}
	issuer := plan.CapabilityIssuance.Contributor
	historical := cborMap(map[string][]byte{
		"base":    cborBytes(base),
		"profile": cborText("identity-capability-issuance-v1"),
		"version": cborUint(1),
		"issuance": cborMap(map[string][]byte{
			"grants": cborArray([][]byte{encodeCapabilityPlan(&plan.CapabilityIssuance.Grants[0])}),
			"contributor": cborMap(map[string][]byte{
				"owner": cborText(issuer.Owner), "contract_id": cborText(issuer.ContractID), "version": cborUint(uint64(issuer.Version)),
			}),
			"magic_link_recipient_user_id": cborText(string(plan.CapabilityIssuance.MagicLinkRecipientUserID)),
		}),
	})
	if plan.CapabilityIssuance.MagicLinkRecipientClass != MagicLinkRecipientClassUnspecified {
		t.Fatal("omitted recipient class is not the historical zero value")
	}
	wire, err := encodeFeaturePlan(b, [32]byte{1}, plan)
	if err != nil || !bytes.Equal(wire, historical) {
		t.Fatal("omitted recipient class changed historical issuance bytes", err)
	}
	restored, err := decodeFeaturePlan(b, [32]byte{1}, historical)
	if err != nil {
		t.Fatal("historical issuance cannot be restored", err)
	}
	plan.Digest = sha256.Sum256(historical)
	if !reflect.DeepEqual(restored, plan) || restored.CapabilityIssuance.MagicLinkRecipientClass != MagicLinkRecipientClassUnspecified {
		t.Fatal("historical issuance acquired a recipient classification")
	}
	again, err := encodeFeaturePlan(b, [32]byte{1}, restored)
	if err != nil || !bytes.Equal(again, historical) {
		t.Fatal("restoring historical issuance changed its exact bytes", err)
	}
}

func TestMagicLinkRecipientClassesDistinguishActualOriginWithSamePublicIntent(t *testing.T) {
	b, original, plan := magicLinkIssuanceFixture(t)
	original.MagicLinkRequestAcceptance, plan.MagicLinkRequestAcceptance = true, true
	original.Audits[0].RetentionClass, plan.Audits[0].RetentionClass = "protected", "protected"
	legacy, err := encodeFeaturePlan(b, [32]byte{1}, plan)
	if err != nil {
		t.Fatal(err)
	}
	var existingWire []byte
	for _, test := range []struct {
		name  string
		class MagicLinkRecipientClass
	}{
		{name: "existing", class: MagicLinkRecipientClassExisting},
		{name: "prospective", class: MagicLinkRecipientClassProspective},
	} {
		t.Run(test.name, func(t *testing.T) {
			classified := plan
			classified.CapabilityIssuance = cloneCapabilityIssuancePlan(plan.CapabilityIssuance)
			classified.CapabilityIssuance.MagicLinkRecipientClass = test.class
			if !preparationFinalDeclaration(b, original, classified) {
				t.Fatal("same public signup intent cannot retain the actual recipient branch")
			}
			wire, err := encodeFeaturePlan(b, [32]byte{1}, classified)
			if err != nil || bytes.Equal(wire, legacy) {
				t.Fatal("actual recipient branch missing from canonical history", err)
			}
			if test.class == MagicLinkRecipientClassExisting {
				existingWire = wire
			} else if bytes.Equal(wire, existingWire) {
				t.Fatal("existing and prospective recipient branches encode identically")
			}
			restored, err := decodeFeaturePlan(b, [32]byte{1}, wire)
			classified.Digest = sha256.Sum256(wire)
			if err != nil || !reflect.DeepEqual(restored, classified) {
				t.Fatal("recipient branch changed on restore", err)
			}
			again, err := encodeFeaturePlan(b, [32]byte{1}, restored)
			if err != nil || !bytes.Equal(again, wire) {
				t.Fatal("explicit recipient branch is not canonically round-trippable", err)
			}
		})
	}
}

func TestMagicLinkRecipientClassRejectsUnknownAndForeignIssuance(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"unknown-class": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.MagicLinkRecipientClass = MagicLinkRecipientClass(255)
		},
		"missing-target": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.MagicLinkRecipientUserID = ""
		},
		"password-registration-target": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.MagicLinkRecipientUserID = ""
			p.CapabilityIssuance.RegistrationUserID = "existing-user"
		},
		"password-reset-target": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.MagicLinkRecipientUserID = ""
			p.CapabilityIssuance.ResetRecipientUserID = "existing-user"
		},
		"foreign-purpose": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.Grants[0].Purpose = "identity.password.reset-complete"
		},
		"foreign-issuer": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CapabilityIssuance.Contributor.ContractID = "foreign.issuance"
		},
		"foreign-operation": func(b *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Operation.OperationID = "identity.password.reset-request"
			b.OperationID = p.Feature.Operation.OperationID
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, original, plan := magicLinkIssuanceFixture(t)
			plan.CapabilityIssuance.MagicLinkRecipientClass = MagicLinkRecipientClassExisting
			if _, err := encodeFeaturePlan(b, [32]byte{1}, plan); err != nil {
				t.Fatal("explicit existing recipient positive control", err)
			}
			mutate(&b, &plan)
			if preparationFinalDeclaration(b, original, plan) {
				t.Fatal("invalid recipient class profile admitted to preparation")
			}
			if _, err := encodeFeaturePlan(b, [32]byte{1}, plan); err == nil {
				t.Fatal("invalid recipient class profile admitted to retained history")
			}
		})
	}
}

func TestMagicLinkRecipientClassProspectiveCannotBorrowExistingFence(t *testing.T) {
	b, _, plan := magicLinkIssuanceFixture(t)
	recipient, err := decodeRecipient(RecipientQuery{TenantID: "tenant", Kind: identity.IdentifierEmail, CanonicalValue: "Canonical@example.test", Eligibility: RecipientVerified}, recipientRowFixture(), "19", "23")
	if err != nil {
		t.Fatal(err)
	}
	b.TenantID = recipient.Query.TenantID
	plan.CapabilityIssuance.MagicLinkRecipientUserID = recipient.User.ID
	plan.CapabilityIssuance.MagicLinkRecipientClass = MagicLinkRecipientClassExisting
	phase := &magicLinkIssuancePhase{resetIssuancePhase{operation: plan.Feature.Operation}}
	state := &workState{binding: b, featureInvocation: phase, magicLinkRecipient: &magicLinkRecipientAdmission{owner: phase, recipient: recipient}}
	payload := capability.Payload{
		Subject: string(recipient.User.ID), Tenant: string(b.TenantID), Resource: "identity.magiclink/identifier", CorrelationID: string(b.CommandID),
		Caveats: map[string]string{
			"magiclink.identifier": "identifier", "magiclink.identifier-version": "11", "magiclink.verification-version": "17",
			"magiclink.identifier-authority-version": "13", "magiclink.user-authority-version": "19", "magiclink.credential-authority-version": "23",
			"magiclink.canonical-email": recipient.Query.CanonicalValue,
		},
	}
	if subject, err := magicLinkIssuanceSubject(state, plan, payload); err != nil || subject != recipient.User.ID {
		t.Fatal("explicit existing class lost its owned signed recipient fence", err)
	}
	plan.CapabilityIssuance.MagicLinkRecipientClass = MagicLinkRecipientClassProspective
	if _, err := magicLinkIssuanceSubject(state, plan, payload); err == nil {
		t.Fatal("prospective class borrowed an existing recipient fence")
	}
}
