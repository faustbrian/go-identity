package postgres

import (
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const passkeySigninCaptchaBridgeProfile = "identity-passkey-signin-captcha-bridge-v1"

// The original CAPTCHA row has an empty user_id and the retained anonymous
// flow, whereas the genuine assertion's final command is a self-user command.
// This closed structural profile grants no authority: the native risk owner
// must authenticate the separate bridge MAC and signed original, and the
// passkey participant must authenticate its genuine assertion transition.
func validPasskeySigninCaptchaBridge(b identity.CommandBinding, p CommandPlan) bool {
	return p.CaptchaEvidence != nil && passkeyMFAOperation(p) &&
		b.ValidateFor(passkeyMFAPrimaryOperation()) == nil && b.UserID != "" && b.AnonymousFlowID == "" &&
		b.ActorKind == authorization.SubjectUser && string(b.ActorID) == string(b.UserID) &&
		b.RecordID == string(b.CommandID) && boundedRiskScope(p.CaptchaEvidence.PasskeySigninAnonymousFlow)
}

func passkeySigninCaptchaMFAPreparation(p CommandPlan) bool {
	return p.MFAContinuation != nil && p.CaptchaEvidence != nil && passkeyMFAOperation(p) &&
		boundedRiskScope(p.CaptchaEvidence.PasskeySigninAnonymousFlow)
}
