package postgres

import identity "github.com/faustbrian/go-identity"

const signupCaptchaIssuanceField = "signup.captcha.issuance-command"

func captchaSignupOperation(op identity.FeatureOperation) bool {
	if op.SchemaVersion != 1 || op.RecordRequirement != identity.FeatureRecordOmitted ||
		op.SubjectRequirement != identity.FeatureSubjectAnonymousFlow {
		return false
	}
	switch op.OperationID {
	case "identity.password.signup":
		return op.Owner == "identity/password" && op.SchemaID == "password-signup"
	case "identity.username.signup":
		return op.Owner == "identity/username" && op.SchemaID == "username-signup"
	default:
		return false
	}
}

func signupCaptchaProfile(b identity.CommandBinding, p CommandPlan) bool {
	return p.SignupAcceptance && p.SignupCaptchaRequired && p.Feature != nil && captchaSignupOperation(p.Feature.Operation) &&
		b.ValidateFor(p.Feature.Operation) == nil && b.UserID == "" && b.AnonymousFlowID != "" &&
		p.Capability == nil && p.OTP == nil && p.RiskEvidence == nil && p.CommandCounters == nil && !p.CaptchaReplayReservation
}

func signupCaptchaOriginalIssuance(s identity.FeatureCommandSpec) (identity.CommandID, bool) {
	if !captchaSignupOperation(s.Operation) {
		return "", false
	}
	for _, f := range s.Fields {
		if f.Name != signupCaptchaIssuanceField {
			continue
		}
		id, err := identity.ParseCommandID(f.Value.Text)
		return id, f.Value.Kind == identity.FeatureText && err == nil && id != s.Binding.CommandID
	}
	return "", false
}

// Match the prepared consumer to the already frozen native issuance identity,
// not just to a structurally valid CAPTCHA declaration. The risk participant
// authenticates the full signed scope and owns every one-use database phase.
func sameSignupCaptchaIssuance(original, generated identity.Command, p CommandPlan) bool {
	a, originalOK := original.PasswordSignupInputFeature()
	z, generatedOK := generated.PasswordSignupFeature()
	if !originalOK || !generatedOK || a.Binding != z.Binding || p.CaptchaEvidence == nil {
		return false
	}
	want, valid := signupCaptchaOriginalIssuance(a)
	got, retained := signupCaptchaOriginalIssuance(z)
	return valid && retained && got == want && string(want) == p.CaptchaEvidence.IssuanceCommandID
}
