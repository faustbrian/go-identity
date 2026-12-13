package passwordpostgres

import (
	"strings"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpostgres "github.com/faustbrian/go-identity/risk/postgres"
)

const signupCaptchaIssuanceFieldName = "signup.captcha.issuance-command"

func signupCaptchaIssuanceField(b identity.CommandBinding) (identity.FeatureField, error) {
	id, err := signupCaptchaIssuanceID(b)
	if err != nil {
		return identity.FeatureField{}, err
	}
	return identity.FeatureField{Name: signupCaptchaIssuanceFieldName,
		Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(id)}}, nil
}

func signupCaptchaSelection(fields []identity.FeatureField) string {
	for _, field := range fields {
		if field.Name == signupCaptchaIssuanceFieldName && field.Value.Kind == identity.FeatureText {
			return field.Value.Text
		}
	}
	return ""
}

// Only the existing authenticated encrypted preparation may serialize this
// native projection. The CAPTCHA adapter authenticates it again on restore.
type signupStoredCaptchaPlan kernel.CaptchaEvidencePlan

type signupCaptchaCheckpoint struct {
	Plan   signupStoredCaptchaPlan
	Fields []identity.FeatureField
}

func prepareSignupCaptchaCheckpoint(command identity.Command, use risk.CaptchaEvidenceUse) (*signupCaptchaCheckpoint, error) {
	original, ok := command.PasswordSignupFeature()
	if !ok {
		return nil, password.ErrPasswordWork
	}
	mapUse := riskpostgres.MapCaptchaUsePasswordSignup
	if original.Operation == usernameSignupOperation() {
		mapUse = riskpostgres.MapCaptchaUseUsernameSignup
	}
	mapped, plan, err := mapUse(use, command)
	if err != nil {
		return nil, password.ErrPasswordWork
	}
	spec, ok := mapped.PasswordSignupFeature()
	if !ok || signupCaptchaSelection(spec.Fields) == "" || signupCaptchaSelection(spec.Fields) != plan.IssuanceCommandID {
		return nil, password.ErrPasswordWork
	}
	checkpoint := &signupCaptchaCheckpoint{Plan: signupStoredCaptchaPlan(plan)}
	for _, field := range spec.Fields {
		if strings.HasPrefix(field.Name, "captcha.") {
			checkpoint.Fields = append(checkpoint.Fields, field)
		}
	}
	return checkpoint, nil
}

func validSignupCaptchaCheckpoint(spec identity.FeatureCommandSpec, checkpoint *signupCaptchaCheckpoint) bool {
	selected := signupCaptchaSelection(spec.Fields)
	if checkpoint == nil {
		return selected == ""
	}
	if selected == "" || selected != checkpoint.Plan.IssuanceCommandID || len(checkpoint.Fields) == 0 ||
		len(checkpoint.Fields)+len(spec.Fields) > 128 || checkpoint.Plan.Signature == ([32]byte{}) {
		return false
	}
	for _, field := range checkpoint.Fields {
		if !strings.HasPrefix(field.Name, "captcha.") {
			return false
		}
	}
	return true
}
