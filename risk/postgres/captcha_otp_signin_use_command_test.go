package postgres

import (
	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
	"testing"
)

func TestCaptchaOTPSigninPreservesOriginalCodeAndFlow(t *testing.T) {
	flow := captchaFlowFixture()
	flow.Operation = "identity.otp.signin"
	use, key, _, spec := captchaUseCommandFixture(t, flow)
	spec.Operation = identity.FeatureOperation{Owner: "identity/otp", OperationID: string(flow.Operation), SchemaID: "identity-otp-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	spec.Binding.RecordID, spec.Binding.SchemaID = "", spec.Operation.SchemaID
	code, _ := auth.NewOneTimeCode("123456")
	cookie := bearer.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	original, err := identity.NewFeatureOneTimeCodePreAuthCommand(spec, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	mapped, plan, err := MapCaptchaUseOTPSignin(use, original)
	if err != nil {
		t.Fatal("native OTP CAPTCHA mapping denied", err)
	}
	if _, ok := mapped.OneTimeCode(); !ok {
		t.Fatal("original OTP code lost")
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
	if _, _, err := MapCaptchaUseOTPSignin(use, mapped); err == nil {
		t.Fatal("duplicate CAPTCHA custody accepted")
	}
	foreign := spec
	foreign.Binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
	changed, _ := identity.NewFeatureOneTimeCodePreAuthCommand(foreign, code, cookie)
	if _, _, err := MapCaptchaUseOTPSignin(use, changed); err == nil {
		t.Fatal("foreign command accepted")
	}
}
