package postgres

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func otpSendCaptchaPreparationFixture(t *testing.T, suppressed bool) (identity.CommandBinding, CommandPlan, CommandPlan) {
	t.Helper()
	b, original, _ := signupPreparationPlanFixture(t)
	op := otpSendPreAuthOperation()
	original.Lifecycle = &LifecyclePlan{EventType: "otp.sent.v1", AfterVersion: 1}
	if suppressed {
		op = otpSendPreAuthSuppressedOperation()
		original.Lifecycle = &LifecyclePlan{EventType: "otp.send.accepted.v1"}
	}
	original.Feature = &FeatureRegistration{Contributor: otpDescriptor(), Operation: op}
	original.Contributors = append([]ContributorDescriptor(nil), original.Contributors...)
	original.Contributors[3] = original.Feature.Contributor
	original.SubjectType = "authentication_attempt"
	original.Audits = append([]AuditPlan(nil), original.Audits...)
	original.Audits[0].EventType, original.Audits[0].RetentionClass = "identity.otp.request", "standard"
	b.OperationID, b.SchemaID = op.OperationID, op.SchemaID
	if !suppressed {
		b.RecordID = "AwMDAwMDAwMDAwMDAwMDAw"
	}
	final := original
	_, evidence := captchaUsePlanFixture(t)
	final.CaptchaEvidence = cloneCaptchaEvidencePlan(evidence.CaptchaEvidence)
	id, err := OTPSendCaptchaIssuanceID(b)
	if err != nil {
		t.Fatal(err)
	}
	final.CaptchaEvidence.IssuanceCommandID = string(id)
	final.Contributors = append(append([]ContributorDescriptor(nil), original.Contributors...),
		ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1})
	if !suppressed {
		final.Delivery = deliveryTestPlan()
		final.Contributors = append(final.Contributors, final.Delivery.Contributor)
	}
	return b, original, final
}

func TestOTPSendCaptchaPreparationRetainsOriginalDeclaration(t *testing.T) {
	for _, suppressed := range []bool{false, true} {
		b, original, final := otpSendCaptchaPreparationFixture(t, suppressed)
		legacy, err := encodeFeaturePlan(b, [32]byte{1}, original)
		if err != nil {
			t.Fatal(err)
		}
		if !preparationFinalDeclaration(b, original, final) {
			t.Fatal("original pre-auth OTP send cannot retain signed CAPTCHA use", suppressed)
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
			t.Fatal("ordinary OTP send bytes changed", err)
		}
	}
}

func TestOTPSendCaptchaPreparationConservesExactPlan(t *testing.T) {
	for name, change := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"foreign issuance": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.CaptchaEvidence.IssuanceCommandID = "AgICAgICAgICAgICAgICAg"
		},
		"risk participant omitted": func(_ *identity.CommandBinding, p *CommandPlan) { p.Contributors = p.Contributors[:4] },
		"changed original audit":   func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].BindingDigest[0]++ },
		"changed lifecycle":        func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.EventType = "session.created.v1" },
		"signup promoted":          func(_ *identity.CommandBinding, p *CommandPlan) { p.SignupAcceptance = true },
		"new issuance":             func(_ *identity.CommandBinding, p *CommandPlan) { p.CapabilityIssuance = issuanceTestPlan() },
		"new risk evidence":        func(_ *identity.CommandBinding, p *CommandPlan) { p.RiskEvidence = &RiskEvidencePlan{} },
		"session subject":          func(b *identity.CommandBinding, _ *CommandPlan) { b.UserID = "user" },
		"foreign contributor": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Feature = &FeatureRegistration{Contributor: anonymousCreationDescriptor(), Operation: p.Feature.Operation}
		},
	} {
		for _, suppressed := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				b, original, final := otpSendCaptchaPreparationFixture(t, suppressed)
				lifecycle := *final.Lifecycle
				final.Lifecycle = &lifecycle
				final.Audits = append([]AuditPlan(nil), final.Audits...)
				evidence := *final.CaptchaEvidence
				final.CaptchaEvidence = &evidence
				change(&b, &final)
				if preparationFinalDeclaration(b, original, final) {
					t.Fatal("CAPTCHA attachment changed the original declaration")
				}
			})
		}
	}
	b, original, final := otpSendCaptchaPreparationFixture(t, true)
	final.Delivery = deliveryTestPlan()
	final.Contributors = append(final.Contributors, final.Delivery.Contributor)
	if preparationFinalDeclaration(b, original, final) {
		t.Fatal("suppressed OTP send gained delivery")
	}
	b, original, final = otpSendCaptchaPreparationFixture(t, false)
	original.CaptchaEvidence = final.CaptchaEvidence
	if preparationFinalDeclaration(b, original, final) {
		t.Fatal("original OTP send declaration carried CAPTCHA custody")
	}
}

func TestOTPSendCaptchaPreservesOriginalFields(t *testing.T) {
	b, _, _ := otpSendCaptchaPreparationFixture(t, true)
	risk := identity.FeatureField{Name: "otp.send-risk-input", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{1, 2}}}
	captcha := identity.FeatureField{Name: "captcha.use-signature", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{3, 4}}}
	build := func(op identity.FeatureOperation, binding identity.CommandBinding, fields ...identity.FeatureField) identity.Command {
		t.Helper()
		return featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	}
	op := otpSendPreAuthSuppressedOperation()
	original, final := build(op, b, risk), build(op, b, risk, captcha)
	if !sameOTPSendCaptchaIntent(original, final) {
		t.Fatal("suppressed fields changed while attaching checked use")
	}
	changed := risk
	changed.Value.Bytes = []byte{1, 3}
	if sameOTPSendCaptchaIntent(original, build(op, b, changed, captcha)) ||
		sameOTPSendCaptchaIntent(original, build(op, b, captcha)) ||
		sameOTPSendCaptchaIntent(original, original) ||
		sameOTPSendCaptchaIntent(final, final) ||
		sameOTPSendCaptchaIntent(original, build(op, b, risk, captcha, identity.FeatureField{Name: "extra", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}})) {
		t.Fatal("checked attachment replaced or broadened suppressed fields")
	}
	issued, _, _ := otpSendCaptchaPreparationFixture(t, false)
	generated := identity.FeatureField{Name: "otp.challenge", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: []byte{5}}}
	issuedOriginal := build(otpSendPreAuthOperation(), issued, risk)
	if !sameOTPSendCaptchaIntent(issuedOriginal, build(otpSendPreAuthOperation(), issued, generated, captcha)) {
		t.Fatal("generated issuance could not attach checked use")
	}
	if sameOTPSendCaptchaIntent(issuedOriginal, build(otpSendPreAuthOperation(), issued, generated)) {
		t.Fatal("selected issuance omitted CAPTCHA custody")
	}
	foreign := issued
	foreign.CommandID = "BAQEBAQEBAQEBAQEBAQEBA"
	if sameOTPSendCaptchaIntent(issuedOriginal, build(otpSendPreAuthOperation(), foreign, generated, captcha)) {
		t.Fatal("generated issuance changed its original binding")
	}
}

func TestOTPSendCaptchaIssuanceRetainsOriginalIdentity(t *testing.T) {
	issued, _, _ := otpSendCaptchaPreparationFixture(t, false)
	suppressed, _, _ := otpSendCaptchaPreparationFixture(t, true)
	id, err := OTPSendCaptchaIssuanceID(issued)
	if err != nil || id == issued.CommandID {
		t.Fatal("original issuance must differ from its consumer", err)
	}
	hidden, err := OTPSendCaptchaIssuanceID(suppressed)
	if err != nil || hidden != id {
		t.Fatal("suppressed send derived a distinguishable issuance", err)
	}
	anonymous, err := AnonymousSigninCaptchaIssuanceID(identity.CommandBinding{})
	if err == nil && anonymous == id {
		t.Fatal("issuance identity aliases another action")
	}
	other := issued
	other.TenantID = "another-tenant"
	foreign, err := OTPSendCaptchaIssuanceID(other)
	if err != nil || foreign == id {
		t.Fatal("original issuance crossed tenant scope", err)
	}
	session := issued
	session.SchemaID = "identity-otp-send"
	if _, err := OTPSendCaptchaIssuanceID(session); err == nil {
		t.Fatal("session send selected anonymous CAPTCHA issuance")
	}
}
