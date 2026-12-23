package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func magicLinkRequestCaptchaFixture(t *testing.T, accepted, delivered bool) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	b, original, issued := magicLinkIssuanceFixture(t)
	registration := *original.Feature
	registration.Operation = MagicLinkRequestCaptchaOperation()
	original.Feature = &registration
	b.SchemaID = registration.Operation.SchemaID
	original.MagicLinkRequestAcceptance = accepted
	final := original
	_, evidence := captchaUsePlanFixture(t)
	final.CaptchaEvidence = cloneCaptchaEvidencePlan(evidence.CaptchaEvidence)
	issuance, err := MagicLinkRequestCaptchaIssuanceID(b)
	if err != nil {
		t.Fatal(err)
	}
	final.CaptchaEvidence.IssuanceCommandID = string(issuance)
	final.Contributors = append(append([]ContributorDescriptor(nil), original.Contributors...),
		ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1})
	if delivered {
		final.CapabilityIssuance = issued.CapabilityIssuance
		final.Delivery = deliveryTestPlan()
		final.Delivery.Intents[0].Purpose = "identity.magic-link.request"
		final.Delivery.Intents[0].SubjectID = string(final.CapabilityIssuance.MagicLinkRecipientUserID)
		final.Delivery.Intents[0].ExpiresAt = final.CapabilityIssuance.Grants[0].ExpiresAt
		final.Contributors = append(final.Contributors, final.CapabilityIssuance.Contributor, final.Delivery.Contributor)
	}
	return b, original, final
}

func TestMagicLinkRequestCaptchaPreparationConservesSignedOriginal(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		for _, delivered := range []bool{false, true} {
			b, original, final := magicLinkRequestCaptchaFixture(t, accepted, delivered)
			if !preparationRetainsDeclaration(original) || !preparationFinalDeclaration(b, original, final) {
				t.Fatalf("original CAPTCHA preparation unavailable: accepted=%v delivered=%v", accepted, delivered)
			}
			for _, plan := range []CommandPlan{original, final} {
				wire, err := encodeFeaturePlan(b, [32]byte{1}, plan)
				if err != nil {
					t.Fatal("original declaration cannot be retained", err)
				}
				restored, err := decodeFeaturePlan(b, [32]byte{1}, wire)
				if err != nil || restored.Feature.Operation != MagicLinkRequestCaptchaOperation() || restored.MagicLinkRequestAcceptance != accepted || (restored.CaptchaEvidence == nil) != (plan.CaptchaEvidence == nil) {
					t.Fatal("original declaration changed on restore", err)
				}
				again, err := encodeFeaturePlan(b, [32]byte{1}, restored)
				if err != nil || !bytes.Equal(wire, again) {
					t.Fatal("retained declaration is not canonical", err)
				}
			}
		}
	}
}

func TestMagicLinkRequestCaptchaPreparationRequiresItsAcceptedProof(t *testing.T) {
	for name, change := range map[string]func(identity.CommandBinding, *CommandPlan){
		"proof omitted": func(_ identity.CommandBinding, p *CommandPlan) { p.CaptchaEvidence = nil },
		"issuance is the consumer": func(b identity.CommandBinding, p *CommandPlan) {
			p.CaptchaEvidence.IssuanceCommandID = string(b.CommandID)
		},
		"risk participant omitted": func(_ identity.CommandBinding, p *CommandPlan) {
			p.Contributors = p.Contributors[:len(p.Contributors)-1]
		},
		"acceptance promoted":       func(_ identity.CommandBinding, p *CommandPlan) { p.MagicLinkRequestAcceptance = true },
		"signup promoted":           func(_ identity.CommandBinding, p *CommandPlan) { p.SignupAcceptance = true },
		"delivery without issuance": func(_ identity.CommandBinding, p *CommandPlan) { p.Delivery = deliveryTestPlan() },
	} {
		t.Run(name, func(t *testing.T) {
			b, original, final := magicLinkRequestCaptchaFixture(t, false, false)
			change(b, &final)
			if preparationFinalDeclaration(b, original, final) {
				t.Fatal("restoration changed original proof or recipient intent")
			}
		})
	}
	b, original, _ := magicLinkRequestCaptchaFixture(t, false, false)
	command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: MagicLinkRequestCaptchaOperation()})
	if reservation, _, err := (&Coordinator{}).ReserveCommand(t.Context(), b, command, original); err == nil || reservation.state != nil {
		t.Fatal("selected request reserved without original gated preparation")
	}
}

func TestMagicLinkRequestCaptchaPreservesOriginalRequestFields(t *testing.T) {
	b, _, _ := magicLinkRequestCaptchaFixture(t, false, false)
	intent := identity.FeatureField{Name: "request.intent", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1, 2}}}
	config := identity.FeatureField{Name: "request.configuration", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "magiclink-config"}}
	captcha := identity.FeatureField{Name: "captcha.use-signature", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{3, 4}}}
	build := func(fields ...identity.FeatureField) identity.Command {
		t.Helper()
		return featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: MagicLinkRequestCaptchaOperation(), Fields: fields})
	}
	original, final := build(intent, config), build(intent, config, captcha)
	if !sameMagicLinkRequestCaptchaIntent(original, final) {
		t.Fatal("original intent cannot attach its signed evidence")
	}
	changed := intent
	changed.Value.Bytes = []byte{1, 3}
	if sameMagicLinkRequestCaptchaIntent(original, build(changed, config, captcha)) || sameMagicLinkRequestCaptchaIntent(original, build(intent, captcha)) || sameMagicLinkRequestCaptchaIntent(final, final) {
		t.Fatal("changed or previously attached request replaced the original")
	}
}

func TestMagicLinkRequestCaptchaIssuanceRetainsOriginalScope(t *testing.T) {
	b, _, _ := magicLinkRequestCaptchaFixture(t, false, false)
	want, err := MagicLinkRequestCaptchaIssuanceID(b)
	if err != nil || want == b.CommandID {
		t.Fatal("original issuance is not distinct", err)
	}
	again, err := MagicLinkRequestCaptchaIssuanceID(b)
	if err != nil || again != want {
		t.Fatal("original issuance changed on retry", err)
	}
	otherTenant := b
	otherTenant.TenantID = "other-tenant"
	other, err := MagicLinkRequestCaptchaIssuanceID(otherTenant)
	if err != nil || other == want {
		t.Fatal("original issuance crossed tenants", err)
	}
	legacy := b
	legacy.SchemaID = "magic-link-request"
	if _, err := MagicLinkRequestCaptchaIssuanceID(legacy); err == nil {
		t.Fatal("ordinary request silently selected CAPTCHA")
	}
	reset := b
	reset.OperationID, reset.SchemaID = "identity.password.reset-request", PasswordResetRequestCaptchaOperation().SchemaID
	resetID, err := PasswordResetRequestCaptchaIssuanceID(reset)
	if err != nil || resetID == want {
		t.Fatal("magic-link and reset share an issuance identity", err)
	}
}
