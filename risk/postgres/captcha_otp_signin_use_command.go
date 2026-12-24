package postgres

import (
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// MapCaptchaUseOTPSignin attaches signed one-use evidence to the exact anonymous
// email OTP signin, preserving its original code and pre-auth cookie. It grants
// no freshness, authentication or durable use; enlist the risk repository and
// returned plan in the OTP owner's sole coordinator transaction.
func MapCaptchaUseOTPSignin(use risk.CaptchaEvidenceUse, command identity.Command) (identity.Command, kernel.CaptchaEvidencePlan, error) {
	spec, ok := command.Feature()
	operation := identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.signin", SchemaID: "identity-otp-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	code, hasCode := command.OneTimeCode()
	cookie, hasCookie := command.PreAuthCookie()
	if !ok || spec.Operation != operation || !hasCode || !hasCookie || use.Prepared().Original.Binding.Replay.Flow.Kind != risk.FlowPreAuth {
		return identity.Command{}, kernel.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	return mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
		return identity.NewFeatureOneTimeCodePreAuthCommand(s, code, cookie)
	})
}

// MapCaptchaUsePhoneOTPSignin is MapCaptchaUseOTPSignin for the selected
// identity.phone.signin SMS-code signin: it binds one signed use to the exact
// phone operation and refuses every other operation.
func MapCaptchaUsePhoneOTPSignin(use risk.CaptchaEvidenceUse, command identity.Command) (identity.Command, kernel.CaptchaEvidencePlan, error) {
	spec, ok := command.Feature()
	operation := identity.FeatureOperation{Owner: "identity/phone", OperationID: "identity.phone.signin", SchemaID: "identity.phone.signin.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	code, hasCode := command.OneTimeCode()
	cookie, hasCookie := command.PreAuthCookie()
	if !ok || spec.Operation != operation || !hasCode || !hasCookie || use.Prepared().Original.Binding.Replay.Flow.Kind != risk.FlowPreAuth {
		return identity.Command{}, kernel.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	return mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
		return identity.NewFeatureOneTimeCodePreAuthCommand(s, code, cookie)
	})
}
