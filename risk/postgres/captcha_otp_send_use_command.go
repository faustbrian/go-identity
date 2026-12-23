package postgres

import (
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
)

// MapCaptchaUseOTPSend attaches signed one-use evidence to the exact anonymous
// pre-auth email OTP send, preserving its original pre-auth cookie. Issued and
// suppressed (absent-recipient) sends map identically, so the evidence never
// reveals whether a recipient exists. It grants no freshness, delivery or
// durable use; enlist the risk repository and the returned plan in the OTP
// owner's sole coordinator transaction. Session sends and every other
// operation are refused.
func MapCaptchaUseOTPSend(use risk.CaptchaEvidenceUse, command identity.Command) (identity.Command, kernel.CaptchaEvidencePlan, error) {
	spec, ok := command.Feature()
	cookie, hasCookie := command.PreAuthCookie()
	_, hasCode := command.OneTimeCode()
	if !ok || !captchaOTPSendOperation(spec.Operation) || !hasCookie || hasCode || use.Prepared().Original.Binding.Replay.Flow.Kind != risk.FlowPreAuth {
		return identity.Command{}, kernel.CaptchaEvidencePlan{}, risk.ErrInvalidEvidenceExecution
	}
	return mapCaptchaUseCommand(use, spec, func(s identity.FeatureCommandSpec) (identity.Command, error) {
		return identity.NewFeaturePreAuthCommand(s, cookie)
	})
}

func captchaOTPSendOperation(op identity.FeatureOperation) bool {
	issued := identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.send", SchemaID: "identity-otp-send-preauth", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	suppressed := issued
	suppressed.SchemaID, suppressed.RecordRequirement = "identity-otp-send-preauth-suppressed", identity.FeatureRecordOmitted
	return op == issued || op == suppressed
}
