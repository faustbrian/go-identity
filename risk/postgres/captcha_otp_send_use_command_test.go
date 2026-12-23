package postgres

import (
	"testing"

	bearer "github.com/faustbrian/go-authentication/v2"
	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

func TestCaptchaOTPSendPreservesOriginalFlowCookie(t *testing.T) {
	flow := captchaFlowFixture()
	flow.Operation = "identity.otp.send"
	use, key, _, spec := captchaUseCommandFixture(t, flow)
	spec.Operation = identity.FeatureOperation{Owner: "identity/otp", OperationID: string(flow.Operation), SchemaID: "identity-otp-send-preauth", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	spec.Binding.SchemaID = spec.Operation.SchemaID
	if spec.Binding.RecordID == "" {
		spec.Binding.RecordID = "AgICAgICAgICAgICAgICAg"
	}
	cookie := bearer.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	original, err := identity.NewFeaturePreAuthCommand(spec, cookie)
	if err != nil {
		t.Fatal(err)
	}
	mapped, plan, err := MapCaptchaUseOTPSend(use, original)
	if err != nil {
		t.Fatal("native OTP send CAPTCHA mapping denied", err)
	}
	if got, ok := mapped.PreAuthCookie(); !ok || got.Token() != cookie.Token() {
		t.Fatal("original flow cookie lost")
	}
	if _, ok := mapped.OneTimeCode(); ok {
		t.Fatal("send gained a one-time code")
	}
	if _, err := restoreCaptchaUseCommand(mapped, []risk.EvidenceKey{key}, 3); err != nil {
		t.Fatal("signed use lost", err)
	}
	if plan != captchaUsePlan(use.Prepared()) {
		t.Fatal("signed plan changed")
	}
	if _, _, err := MapCaptchaUseOTPSend(use, mapped); err == nil {
		t.Fatal("duplicate CAPTCHA custody accepted")
	}
	foreign := spec
	foreign.Binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
	changed, _ := identity.NewFeaturePreAuthCommand(foreign, cookie)
	if _, _, err := MapCaptchaUseOTPSend(use, changed); err == nil {
		t.Fatal("foreign command accepted")
	}
	session := spec
	session.Operation.SchemaID, session.Binding.SchemaID = "identity-otp-send", "identity-otp-send"
	other, err := identity.NewFeaturePreAuthCommand(session, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := MapCaptchaUseOTPSend(use, other); err == nil {
		t.Fatal("session-schema send accepted")
	}
	code, _ := auth.NewOneTimeCode("123456")
	signin := spec
	signin.Operation = identity.FeatureOperation{Owner: "identity/otp", OperationID: "identity.otp.signin", SchemaID: "identity-otp-signin", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	signin.Binding.OperationID, signin.Binding.SchemaID, signin.Binding.RecordID = signin.Operation.OperationID, signin.Operation.SchemaID, ""
	other, err = identity.NewFeatureOneTimeCodePreAuthCommand(signin, code, cookie)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := MapCaptchaUseOTPSend(use, other); err == nil {
		t.Fatal("OTP signin command accepted as send")
	}
}

func TestCaptchaOTPSendMapsSuppressedSendIdentically(t *testing.T) {
	flow := captchaFlowFixture()
	flow.Operation = "identity.otp.send"
	use, key, _, spec := captchaUseCommandFixture(t, flow)
	issued := identity.FeatureOperation{Owner: "identity/otp", OperationID: string(flow.Operation), SchemaID: "identity-otp-send-preauth", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
	suppressed := issued
	suppressed.SchemaID, suppressed.RecordRequirement = "identity-otp-send-preauth-suppressed", identity.FeatureRecordOmitted
	cookie := bearer.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")
	build := func(op identity.FeatureOperation, record string) identity.Command {
		t.Helper()
		s := spec
		s.Operation = op
		s.Binding.SchemaID, s.Binding.RecordID = op.SchemaID, record
		command, err := identity.NewFeaturePreAuthCommand(s, cookie)
		if err != nil {
			t.Fatal(err)
		}
		return command
	}
	a, planA, err := MapCaptchaUseOTPSend(use, build(issued, "AgICAgICAgICAgICAgICAg"))
	if err != nil {
		t.Fatal("issued send denied", err)
	}
	z, planZ, err := MapCaptchaUseOTPSend(use, build(suppressed, ""))
	if err != nil {
		t.Fatal("suppressed send denied", err)
	}
	if planA != planZ {
		t.Fatal("suppression changed the signed plan")
	}
	x, _ := a.Feature()
	y, _ := z.Feature()
	if len(x.Fields) != len(y.Fields) {
		t.Fatal("suppression changed the CAPTCHA field set")
	}
	for i := range x.Fields {
		if x.Fields[i].Name != y.Fields[i].Name {
			t.Fatal("suppression changed the CAPTCHA field set")
		}
	}
	if got, ok := z.PreAuthCookie(); !ok || got.Token() != cookie.Token() {
		t.Fatal("suppressed send lost its original flow cookie")
	}
	if _, err := restoreCaptchaUseCommand(z, []risk.EvidenceKey{key}, 3); err != nil {
		t.Fatal("suppressed signed use lost", err)
	}
	other := suppressed
	other.SchemaID = "identity-otp-send-suppressed"
	if _, _, err := MapCaptchaUseOTPSend(use, build(other, "")); err == nil {
		t.Fatal("session suppressed send accepted")
	}
}
