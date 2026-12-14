package postgres

import (
	"bytes"
	"crypto/sha256"
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func phoneSignupNeutralPlanFixture(t *testing.T, delivery bool) (identity.CommandBinding, CommandPlan) {
	t.Helper()
	_, _, command, _, _ := phoneSignupAvailabilityFixture(t, "apply")
	spec, _ := command.Feature()
	_, _, p := featurePlanFixture(t)
	registration := PhoneSignupSendRegistration()
	p.Feature = &registration
	p.Contributors[len(p.Contributors)-1] = registration.Contributor
	p.SubjectType = "authentication_attempt"
	p.Lifecycle = &LifecyclePlan{EventType: "otp.sent.v1", AfterVersion: 1}
	p.Audits[0].EventType = "identity.identifier.request_verification"
	p.Audits[0].RetentionClass, p.Audits[0].Required = "standard", true
	if delivery {
		p.Delivery = deliveryTestPlan()
		p.Delivery.Intents[0].SubjectID = spec.Binding.AnonymousFlowID
		p.Contributors = append(p.Contributors, p.Delivery.Contributor)
	}
	return spec.Binding, p
}

func TestPhoneSignupNeutralPlanRetainsBothOriginalBranches(t *testing.T) {
	for _, delivery := range []bool{false, true} {
		b, p := phoneSignupNeutralPlanFixture(t, delivery)
		legacy, err := encodeFeaturePlan(b, [32]byte{1}, p)
		if err != nil {
			t.Fatal("existing request declaration", err)
		}
		p.PhoneSignupRequestAcceptance = true
		wire, err := encodeFeaturePlan(b, [32]byte{1}, p)
		if err != nil || bytes.Equal(legacy, wire) {
			t.Fatal("neutral outcome is not frozen with the original declaration", err)
		}
		got, err := decodeFeaturePlan(b, [32]byte{1}, wire)
		p.Digest = sha256.Sum256(wire)
		if err != nil || !reflect.DeepEqual(got, p) {
			t.Fatal("original request branches changed on restoration", err)
		}
		p.PhoneSignupRequestAcceptance = false
		after, err := encodeFeaturePlan(b, [32]byte{1}, p)
		if err != nil || !bytes.Equal(legacy, after) {
			t.Fatal("unselected plan bytes changed", err)
		}
	}
	b, original := phoneSignupNeutralPlanFixture(t, false)
	_, final := phoneSignupNeutralPlanFixture(t, true)
	original.PhoneSignupRequestAcceptance, final.PhoneSignupRequestAcceptance = true, true
	if !preparationFinalDeclaration(b, original, final) {
		t.Fatal("original neutral branch was not conserved through delivery preparation")
	}
	final.PhoneSignupRequestAcceptance = false
	if preparationFinalDeclaration(b, original, final) || preparationFinalDeclaration(b, final, original) {
		t.Fatal("restoration substituted the original neutral branch")
	}
}

func TestPhoneSignupNeutralPlanIsExact(t *testing.T) {
	for name, mutate := range map[string]func(*identity.CommandBinding, *CommandPlan){
		"enrollment": func(b *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Operation = phoneEnrollmentOperation()
			b.SchemaID = p.Feature.Operation.SchemaID
		},
		"other owner": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Feature.Contributor.Owner = "identity/otp/postgres"
		},
		"different record":      func(b *identity.CommandBinding, _ *CommandPlan) { b.RecordID = "other-challenge" },
		"authenticated":         func(b *identity.CommandBinding, _ *CommandPlan) { b.UserID, b.AnonymousFlowID = "user", "" },
		"password acceptance":   func(_ *identity.CommandBinding, p *CommandPlan) { p.SignupAcceptance = true },
		"magic link acceptance": func(_ *identity.CommandBinding, p *CommandPlan) { p.MagicLinkRequestAcceptance = true },
		"proof consumption":     func(_ *identity.CommandBinding, p *CommandPlan) { p.OTP = &OTPAttemptPlan{} },
		"risk participant":      func(_ *identity.CommandBinding, p *CommandPlan) { p.RiskEvidence = &RiskEvidencePlan{} },
		"incorrect audit": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Audits[0].EventType = "identity.phone.send-verification"
		},
		"optional audit":             func(_ *identity.CommandBinding, p *CommandPlan) { p.Audits[0].Required = false },
		"wrong lifecycle":            func(_ *identity.CommandBinding, p *CommandPlan) { p.Lifecycle.AfterVersion = 0 },
		"different delivery subject": func(_ *identity.CommandBinding, p *CommandPlan) { p.Delivery.Intents[0].SubjectID = "other-challenge" },
		"extra delivery": func(_ *identity.CommandBinding, p *CommandPlan) {
			p.Delivery.Intents = append(p.Delivery.Intents, p.Delivery.Intents[0])
		},
	} {
		t.Run(name, func(t *testing.T) {
			b, p := phoneSignupNeutralPlanFixture(t, true)
			p.PhoneSignupRequestAcceptance = true
			if _, err := encodeFeaturePlan(b, [32]byte{1}, p); err != nil {
				t.Fatal("positive control", err)
			}
			mutate(&b, &p)
			if _, err := encodeFeaturePlan(b, [32]byte{1}, p); err == nil {
				t.Fatal("foreign declaration gained neutral effect suppression")
			}
		})
	}
}

func TestPhoneSignupNeutralDeliveryRequiresProtectedSelection(t *testing.T) {
	for _, mode := range []string{"selected", "unchecked", "undeclared", "unselected", "staged", "foreign-origin"} {
		t.Run(mode, func(t *testing.T) {
			w, _, _, _, _ := phoneSignupAvailabilityFixture(t, "apply")
			plan := w.state.execution.reservation.plan
			plan.phoneSignupRequestAcceptance = mode != "undeclared"
			w.state.phoneSignupNumberChecked = mode != "unchecked"
			w.state.phoneSignupRequestAccepted = mode != "unselected"
			w.state.delivery = &workDelivery{plan: deliveryTestPlan(), envelopes: make(map[uint16]DeliveryEnvelope)}
			if mode == "staged" {
				w.state.delivery.envelopes[0] = DeliveryEnvelope{KeyID: "test", Ciphertext: []byte{1}}
				w.state.delivery.bytes = 1
			}
			if mode == "foreign-origin" {
				f := *plan.feature
				f.Operation = phoneEnrollmentOperation()
				plan.feature = &f
			}
			err := (&Coordinator{}).persistDelivery(w)
			if (err == nil) != (mode == "selected") {
				t.Fatal("delivery suppression did not require the exact protected no-delivery branch", err)
			}
			if mode == "selected" {
				if err := w.StageDelivery(DeliveryEnvelope{KeyID: "test", Ciphertext: []byte{1}}); err == nil || w.state.failed == nil {
					t.Fatal("neutral request staged delivery")
				}
			}
		})
	}
}
