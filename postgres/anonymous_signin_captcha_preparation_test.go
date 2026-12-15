package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func anonymousSigninCaptchaPreparationFixture(t *testing.T) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	b, original, _ := signupPreparationPlanFixture(t)
	original.Feature = &FeatureRegistration{Contributor: anonymousCreationDescriptor(), Operation: anonymousCreationOperation()}
	original.Contributors = append([]ContributorDescriptor(nil), original.Contributors...)
	original.Contributors[3] = original.Feature.Contributor
	original.SubjectType = "anonymous_flow"
	original.Lifecycle = &LifecyclePlan{EventType: "anonymous.created.v1"}
	original.Audits[0].EventType, original.Audits[0].RetentionClass = "identity.anonymous.create", "protected"
	b.OperationID, b.SchemaID = original.Feature.Operation.OperationID, original.Feature.Operation.SchemaID
	final := original
	_, evidence := captchaUsePlanFixture(t)
	final.CaptchaEvidence = cloneCaptchaEvidencePlan(evidence.CaptchaEvidence)
	id, err := AnonymousSigninCaptchaIssuanceID(b)
	if err != nil {
		t.Fatal(err)
	}
	final.CaptchaEvidence.IssuanceCommandID = string(id)
	final.Contributors = append(append([]ContributorDescriptor(nil), original.Contributors...),
		ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1})
	return b, original, final
}

func TestAnonymousSigninCaptchaPreparationRetainsOriginalDeclaration(t *testing.T) {
	b, original, final := anonymousSigninCaptchaPreparationFixture(t)
	legacy, err := encodeFeaturePlan(b, [32]byte{1}, original)
	if err != nil {
		t.Fatal(err)
	}
	if !preparationFinalDeclaration(b, original, original) || !preparationFinalDeclaration(b, original, final) {
		t.Fatal("original anonymous signin cannot retain optional signed CAPTCHA use")
	}
	wire, err := encodeFeaturePlan(b, [32]byte{1}, final)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodeFeaturePlan(b, [32]byte{1}, wire)
	if err != nil || restored.Feature == nil || *restored.Feature != *original.Feature || restored.CaptchaEvidence == nil || *restored.CaptchaEvidence != *final.CaptchaEvidence {
		t.Fatal("retained original use changed on decode", err)
	}
	again, err := encodeFeaturePlan(b, [32]byte{1}, restored)
	if err != nil || !bytes.Equal(wire, again) {
		t.Fatal("original use does not retain canonical history", err)
	}
	after, err := encodeFeaturePlan(b, [32]byte{1}, original)
	if err != nil || !bytes.Equal(legacy, after) {
		t.Fatal("ordinary anonymous signin bytes changed", err)
	}
}

func TestAnonymousSigninCaptchaPreparationConservesExactPlan(t *testing.T) {
	for name, change := range map[string]func(*CommandPlan){
		"foreign issuance":         func(p *CommandPlan) { p.CaptchaEvidence.IssuanceCommandID = "AgICAgICAgICAgICAgICAg" },
		"risk participant omitted": func(p *CommandPlan) { p.Contributors = p.Contributors[:len(p.Contributors)-1] },
		"changed original audit":   func(p *CommandPlan) { p.Audits[0].BindingDigest[0]++ },
		"changed lifecycle":        func(p *CommandPlan) { p.Lifecycle.EventType = "session.created.v1" },
		"signup promoted":          func(p *CommandPlan) { p.SignupAcceptance = true },
		"new issuance":             func(p *CommandPlan) { p.CapabilityIssuance = issuanceTestPlan() },
		"new delivery":             func(p *CommandPlan) { p.Delivery = deliveryTestPlan() },
	} {
		t.Run(name, func(t *testing.T) {
			b, original, final := anonymousSigninCaptchaPreparationFixture(t)
			final.Audits = append([]AuditPlan(nil), final.Audits...)
			lifecycle := *final.Lifecycle
			final.Lifecycle = &lifecycle
			change(&final)
			if preparationFinalDeclaration(b, original, final) {
				t.Fatal("CAPTCHA attachment changed the original declaration")
			}
		})
	}
}

func TestAnonymousSigninCaptchaPreparationPreservesOriginalFields(t *testing.T) {
	b, _, _ := anonymousSigninCaptchaPreparationFixture(t)
	originalField := identity.FeatureField{Name: "anonymous.request.profile", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1, 2}}}
	captcha := identity.FeatureField{Name: "captcha.use-signature", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{3, 4}}}
	session := identity.FeatureField{Name: "session.result.session.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "session"}}
	build := func(fields ...identity.FeatureField) identity.Command {
		t.Helper()
		return featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: anonymousCreationOperation(), Fields: fields})
	}
	original, final := build(originalField), build(originalField, captcha, session)
	if !sameAnonymousSigninCaptchaIntent(original, final) {
		t.Fatal("original fields changed while attaching checked use and session output")
	}
	changed := originalField
	changed.Value.Bytes = []byte{1, 3}
	if sameAnonymousSigninCaptchaIntent(original, build(changed, captcha, session)) ||
		sameAnonymousSigninCaptchaIntent(original, build(captcha, session)) ||
		sameAnonymousSigninCaptchaIntent(final, final) ||
		sameAnonymousSigninCaptchaIntent(original, build(originalField, captcha, session, identity.FeatureField{Name: "extra", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})) {
		t.Fatal("checked attachment replaced or broadened original fields")
	}
}

func TestAnonymousSigninCaptchaIssuanceRetainsOriginalIdentity(t *testing.T) {
	b, _, _ := anonymousSigninCaptchaPreparationFixture(t)
	id, err := AnonymousSigninCaptchaIssuanceID(b)
	if err != nil || id == b.CommandID {
		t.Fatal("original issuance must differ from its consumer", err)
	}
	again, err := AnonymousSigninCaptchaIssuanceID(b)
	if err != nil || again != id {
		t.Fatal("original issuance changed on retry", err)
	}
	other := b
	other.TenantID = "another-tenant"
	foreign, err := AnonymousSigninCaptchaIssuanceID(other)
	if err != nil || foreign == id {
		t.Fatal("original issuance crossed tenant scope", err)
	}
	other = b
	other.SchemaID = "identity.anonymous.signin.other"
	if _, err := AnonymousSigninCaptchaIssuanceID(other); err == nil {
		t.Fatal("foreign schema selected anonymous CAPTCHA issuance")
	}
}
