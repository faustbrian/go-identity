package postgres

import (
	"testing"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// The SMS-code signin keeps its own phone operation: the mapping binds one
// signed use to it and refuses the email OTP operation and the reverse.
func TestCaptchaPhoneOTPSigninPreservesOriginalCodeAndFlow(t *testing.T) {
	flow := captchaFlowFixture()
	flow.Operation = "identity.phone.signin"
	use, key, _, spec := captchaUseCommandFixture(t, flow)
	spec.Operation = identity.FeatureOperation{Owner: "identity/phone", OperationID: string(flow.Operation), SchemaID: "identity.phone.signin.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	spec.Binding.OperationID, spec.Binding.RecordID, spec.Binding.SchemaID = spec.Operation.OperationID, "", spec.Operation.SchemaID
	code, _ := auth.NewOneTimeCode("123456")
	cookie := bearer.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	original, err := identity.NewFeatureOneTimeCodePreAuthCommand(spec, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := MapCaptchaUseOTPSignin(use, original); err == nil {
		t.Fatal("email OTP mapping accepted the phone operation")
	}
	mapped, plan, err := MapCaptchaUsePhoneOTPSignin(use, original)
	if err != nil {
		t.Fatal("native phone CAPTCHA mapping denied", err)
	}
	if _, ok := mapped.OneTimeCode(); !ok {
		t.Fatal("original SMS code lost")
	}
	if got, ok := mapped.PreAuthCookie(); !ok || got.Token() != cookie.Token() {
		t.Fatal("original flow cookie lost")
	}
	if _, err := restoreCaptchaUseCommand(mapped, []risk.EvidenceKey{key}, 3); err != nil {
		t.Fatal("signed use lost", err)
	}
	if plan != captchaUsePlan(use.Prepared()) {
		t.Fatal("signed plan changed")
	}
	if _, _, err := MapCaptchaUsePhoneOTPSignin(use, mapped); err == nil {
		t.Fatal("duplicate CAPTCHA custody accepted")
	}
	email := spec
	email.Operation = identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.signin", SchemaID: "identity-otp-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	email.Binding.OperationID, email.Binding.SchemaID = email.Operation.OperationID, email.Operation.SchemaID
	if other, err := identity.NewFeatureOneTimeCodePreAuthCommand(email, code, cookie); err == nil {
		if _, _, err := MapCaptchaUsePhoneOTPSignin(use, other); err == nil {
			t.Fatal("phone mapping accepted the email OTP operation")
		}
	}
	foreign := spec
	foreign.Binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
	changed, _ := identity.NewFeatureOneTimeCodePreAuthCommand(foreign, code, cookie)
	if _, _, err := MapCaptchaUsePhoneOTPSignin(use, changed); err == nil {
		t.Fatal("foreign command accepted")
	}
}
