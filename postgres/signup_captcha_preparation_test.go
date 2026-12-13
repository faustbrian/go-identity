package postgres

import (
	"bytes"
	"encoding/base64"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	primitive "github.com/faustbrian/go-password/v2"
)

func TestSignupCaptchaPreparationFreezesOptInAcrossOriginalAndExecution(t *testing.T) {
	b, original, final := signupPreparationPlanFixture(t)
	original.Audits[0].RetentionClass = "protected"
	original.SignupAcceptance, final.SignupAcceptance = true, true
	fingerprint := [32]byte{1}
	legacy, err := encodeFeaturePlan(b, fingerprint, original)
	if err != nil || !preparationFinalDeclaration(b, original, final) {
		t.Fatal("existing signup declaration failed", err)
	}
	original.SignupCaptchaRequired, final.SignupCaptchaRequired = true, true
	_, use := captchaUsePlanFixture(t)
	final.CaptchaEvidence = use.CaptchaEvidence
	final.Contributors = append(append([]ContributorDescriptor(nil), original.Contributors...),
		ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1},
		final.CapabilityIssuance.Contributor)
	if !preparationRetainsDeclaration(original) || !preparationFinalDeclaration(b, original, final) {
		t.Fatal("opted-in signup did not freeze its declaration and require signed evidence")
	}
	for _, plan := range []CommandPlan{original, final} {
		wire, err := encodeFeaturePlan(b, fingerprint, plan)
		if err != nil || bytes.Equal(wire, legacy) {
			t.Fatal("opted-in signup lost its distinct wire declaration", err)
		}
		decoded, err := decodeFeaturePlan(b, fingerprint, wire)
		if err != nil || !decoded.SignupCaptchaRequired || !decoded.SignupAcceptance || (decoded.CaptchaEvidence == nil) != (plan.CaptchaEvidence == nil) {
			t.Fatal("signup CAPTCHA selection or custody disappeared after decode", err)
		}
		if plan.CaptchaEvidence != nil && *decoded.CaptchaEvidence != *plan.CaptchaEvidence {
			t.Fatal("the signed consuming proof changed after decode")
		}
	}
	for name, change := range map[string]func(*CommandPlan, *CommandPlan){
		"uncharged opt-in":  func(a, _ *CommandPlan) { a.SignupCaptchaRequired = false },
		"removed opt-in":    func(_, z *CommandPlan) { z.SignupCaptchaRequired = false },
		"missing proof":     func(_, z *CommandPlan) { z.CaptchaEvidence = nil },
		"wrong participant": func(_, z *CommandPlan) { z.Contributors[4].ContractID = "foreign" },
		"changed operation": func(a, z *CommandPlan) {
			other := *a.Feature
			other.Operation = identity.FeatureOperation{Owner: "identity/username", OperationID: "identity.username.signup", SchemaID: "username-signup", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectAnonymousFlow, RecordRequirement: identity.FeatureRecordOmitted}
			a.Feature, z.Feature = &other, &other
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, z := original, final
			z.Contributors = append([]ContributorDescriptor(nil), final.Contributors...)
			change(&a, &z)
			if preparationFinalDeclaration(b, a, z) {
				t.Fatal("attachment broadened the original signup declaration")
			}
		})
	}
}

func TestSignupCaptchaPreparationBindsExactIssuanceAndForbidsOrdinaryReservation(t *testing.T) {
	s := passwordSignupCodecSpec(true)
	_, use := captchaUsePlanFixture(t)
	const different = "AgICAgICAgICAgICAgICAg"
	secret, err := primitive.NewSecret([]byte("synthetic prepared signup password"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	cookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	withIssuance := func(id string) identity.FeatureCommandSpec {
		changed := s
		if id != "" {
			changed.Fields = append(append([]identity.FeatureField(nil), s.Fields...), identity.FeatureField{
				Name: signupCaptchaIssuanceField, Value: identity.FeatureValue{Kind: identity.FeatureText, Text: id},
			})
		}
		return changed
	}
	input, err := identity.NewFeaturePasswordSignupInputCommand(withIssuance(use.CaptchaEvidence.IssuanceCommandID), secret, cookie)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{use.CaptchaEvidence.IssuanceCommandID, different, "", string(s.Binding.CommandID)} {
		generated, err := identity.NewFeaturePasswordSignupCommand(withIssuance(id), "$synthetic$signup-verifier", cookie)
		if err != nil {
			t.Fatal(err)
		}
		if sameSignupCaptchaIssuance(input, generated, use) != (id == use.CaptchaEvidence.IssuanceCommandID) {
			t.Fatal("invalid selected issuance substitution result")
		}
		if id != use.CaptchaEvidence.IssuanceCommandID {
			continue
		}
		altered := use
		altered.CaptchaEvidence = cloneCaptchaEvidencePlan(use.CaptchaEvidence)
		altered.CaptchaEvidence.IssuanceCommandID = different
		if sameSignupCaptchaIssuance(input, generated, altered) || sameSignupCaptchaIssuance(generated, generated, use) {
			t.Fatal("different proof or non-input command became the original")
		}
		_, selected, final := signupPreparationPlanFixture(t)
		selected.SignupAcceptance, selected.SignupCaptchaRequired = true, true
		final.CaptchaEvidence = cloneCaptchaEvidencePlan(use.CaptchaEvidence)
		for _, plan := range []CommandPlan{selected, final} {
			if reservation, result, err := (&Coordinator{}).ReserveCommand(t.Context(), s.Binding, generated, plan); err == nil || reservation.state != nil || result != (identity.CommandResult{}) {
				t.Fatal("ordinary reservation accepted the protected signup profile or proof")
			}
		}
	}
}

func TestUsernameSignupCaptchaPreparationRequiresItsExactOriginal(t *testing.T) {
	binding, original, final := signupPreparationPlanFixture(t)
	operation := identity.FeatureOperation{Owner: "identity/username", OperationID: "identity.username.signup",
		SchemaID: "username-signup", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectAnonymousFlow,
		RecordRequirement: identity.FeatureRecordOmitted}
	feature := *original.Feature
	feature.Operation = operation
	original.Feature, final.Feature = &feature, &feature
	binding.OperationID, binding.SchemaID = operation.OperationID, operation.SchemaID
	original.SignupAcceptance, final.SignupAcceptance = true, true
	original.SignupCaptchaRequired, final.SignupCaptchaRequired = true, true
	original.Audits[0].RetentionClass = "protected"
	_, use := captchaUsePlanFixture(t)
	final.CaptchaEvidence = use.CaptchaEvidence
	final.Contributors = append(append([]ContributorDescriptor(nil), original.Contributors...),
		ContributorDescriptor{Owner: "identity/risk/postgres", ContractID: "identity.risk.store", Version: 1},
		final.CapabilityIssuance.Contributor)
	if !signupCaptchaProfile(binding, original) || !preparationFinalDeclaration(binding, original, final) {
		t.Fatal("username signup declaration lost the exact consuming CAPTCHA participant")
	}
	fingerprint := [32]byte{1}
	wire, err := encodeFeaturePlan(binding, fingerprint, final)
	if err != nil {
		t.Fatal("encode selected username signup declaration", err)
	}
	restored, err := decodeFeaturePlan(binding, fingerprint, wire)
	if err != nil || restored.Feature == nil || restored.Feature.Operation != operation || !restored.SignupCaptchaRequired ||
		restored.CaptchaEvidence == nil || *restored.CaptchaEvidence != *final.CaptchaEvidence {
		t.Fatal("username signup plan did not restore its distinct operation and original consuming custody", err)
	}
	foreignSpec := passwordSignupCodecSpec(true)
	usernameSpec := foreignSpec
	usernameSpec.Operation = operation
	usernameSpec.Binding.OperationID, usernameSpec.Binding.SchemaID = operation.OperationID, operation.SchemaID
	issuance := identity.FeatureField{Name: signupCaptchaIssuanceField,
		Value: identity.FeatureValue{Kind: identity.FeatureText, Text: use.CaptchaEvidence.IssuanceCommandID}}
	usernameSpec.Fields = append(append([]identity.FeatureField(nil), usernameSpec.Fields...), issuance)
	foreignSpec.Fields = append(append([]identity.FeatureField(nil), foreignSpec.Fields...), issuance)
	secret, err := primitive.NewSecret([]byte("synthetic original username registration"))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	cookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
	input, err := identity.NewFeaturePasswordSignupInputCommand(usernameSpec, secret, cookie)
	if err != nil {
		t.Fatal(err)
	}
	generated, err := identity.NewFeaturePasswordSignupCommand(usernameSpec, "$synthetic$username-signup-verifier", cookie)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := identity.NewFeaturePasswordSignupCommand(foreignSpec, "$synthetic$other-signup-verifier", cookie)
	if err != nil {
		t.Fatal(err)
	}
	if !sameSignupCaptchaIssuance(input, generated, use) || sameSignupCaptchaIssuance(input, foreign, use) {
		t.Fatal("username preparation accepted a relabeled operation or lost original issuance")
	}
}
