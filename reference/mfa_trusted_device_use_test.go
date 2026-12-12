package reference

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func deviceUseRequest(t *testing.T) MFATrustedDeviceUseRequest {
	t.Helper()
	r := nativeTOTPRequest(t)
	token, err := session.ParseToken(strings.Repeat("B", 42) + "A")
	if err != nil {
		t.Fatal(err)
	}
	r.Caller.Request.Action = "identity.mfa.trusted-device-use"
	return MFATrustedDeviceUseRequest{TenantID: r.TenantID, CommandID: r.CommandID, ContinuationID: mfa.ContinuationID(r.ChallengeID), PreAuthID: r.PreAuthID, Proof: r.Proof, Cookie: r.Cookie, Caller: r.Caller, Origin: r.Origin, Callback: r.Callback, Network: r.Network, DeviceToken: token}
}

func TestTrustedDeviceUseRequestPreservesSeparateCookieOnlyOperation(t *testing.T) {
	r := deviceUseRequest(t)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*MFATrustedDeviceUseRequest){
		"totp operation":    func(r *MFATrustedDeviceUseRequest) { r.Caller.Request.Action = "identity.mfa.totp-verify" },
		"wrong child":       func(r *MFATrustedDeviceUseRequest) { r.Caller.Request.Resource.ID = "other" },
		"missing device":    func(r *MFATrustedDeviceUseRequest) { r.DeviceToken = session.Token{} },
		"wrong tenant":      func(r *MFATrustedDeviceUseRequest) { r.Caller.Request.Tenant = "other" },
		"nonbrowser origin": func(r *MFATrustedDeviceUseRequest) { r.Origin = "https://app.test/path" },
		"fragment callback": func(r *MFATrustedDeviceUseRequest) { r.Callback += "#" },
		"missing caller":    func(r *MFATrustedDeviceUseRequest) { r.Caller.Request.Subject.Kind = "" },
	} {
		t.Run(name, func(t *testing.T) {
			copy := r
			mutate(&copy)
			if err := copy.Validate(); err == nil {
				t.Fatal("foreign or incomplete device completion admitted")
			}
		})
	}
}

func TestTrustedDeviceUseCustodyNeverImplicitlySerializes(t *testing.T) {
	r := deviceUseRequest(t)
	for _, value := range []any{r, MFATrustedDeviceUseResult{}, PasswordTrustedDeviceUseConfiguration{}} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("borrowed device or completion custody serialized")
		}
		if strings.Contains(fmt.Sprintf("%#v", value), strings.Repeat("B", 42)) {
			t.Fatal("device credential leaked through diagnostics")
		}
	}
}

func TestTrustedDeviceUseUnavailableWithoutExplicitGraphSelection(t *testing.T) {
	var features FeatureSet
	if service, err := features.PasswordTrustedDeviceUse(); err == nil || service != nil {
		t.Fatal("zero graph selected trusted-device completion")
	}
	_, _, features = serverFixture(t)
	if service, err := features.PasswordTrustedDeviceUse(); err == nil || service != nil {
		t.Fatal("ordinary graph silently enabled remembered-device use")
	}
}

func deviceUseCommandOwner(t *testing.T) *passwordTrustedDeviceUseService {
	t.Helper()
	key, err := session.NewTrustedDeviceLookupKey(1, bytes.Repeat([]byte{79}, 32))
	if err != nil {
		t.Fatal(err)
	}
	intentKey, err := session.NewDigestKey(1, bytes.Repeat([]byte{80}, 32))
	if err != nil {
		t.Fatal(err)
	}
	state := &passwordTrustedDeviceUseState{config: PasswordTrustedDeviceUseConfiguration{ConfigurationID: "device-use-v1", PolicyID: "device-use", IntentKey: intentKey, LookupKeys: map[uint32]session.TrustedDeviceLookupKey{1: key}, CurrentKeyVersion: 1}, base: &magicLinkTOTPState{config: MagicLinkTOTPCompletionConfig{Coordinator: kernel.CoordinatorConfig{AdmissionPolicy: &kernel.CommandQueryPolicy{PolicyVersion: 9}}}}}
	return &passwordTrustedDeviceUseService{state: func() *passwordTrustedDeviceUseState { return state }}
}

func TestTrustedDeviceUseOriginalCommandBindsOpaqueSubmissionWithoutMFAConversion(t *testing.T) {
	r, owner := deviceUseRequest(t), deviceUseCommandOwner(t)
	command, err := owner.originalCommand(r, [32]byte{1}, "subject")
	if err != nil {
		t.Fatal(err)
	}
	f, _ := command.Feature()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	_, cookie := command.PreAuthCookie()
	if f.Operation != trustedDeviceUseOperation() || f.Binding.UserID != "" || f.Binding.AnonymousFlowID != string(r.PreAuthID) || code || recovery || !cookie || len(f.Fields) != 1 || f.Fields[0].Name != "input.device-intent" {
		t.Fatal("original device operation acquired a factor credential or changed anonymous browser scope")
	}
	repeated, err := owner.originalCommand(r, [32]byte{1}, "subject")
	if err != nil {
		t.Fatal(err)
	}
	repeatedFeature, _ := repeated.Feature()
	if !reflect.DeepEqual(f, repeatedFeature) {
		t.Fatal("same original device intent is unstable")
	}
	for name, mutate := range map[string]func(*MFATrustedDeviceUseRequest){
		"device": func(r *MFATrustedDeviceUseRequest) {
			r.DeviceToken, _ = session.ParseToken(strings.Repeat("C", 42) + "A")
		},
		"network":  func(r *MFATrustedDeviceUseRequest) { r.Network = "192.0.2.1" },
		"callback": func(r *MFATrustedDeviceUseRequest) { r.Callback = "https://app.test/other" },
	} {
		t.Run(name, func(t *testing.T) {
			copy := r
			mutate(&copy)
			changed, err := owner.originalCommand(copy, [32]byte{1}, "subject")
			if err != nil {
				t.Fatal(err)
			}
			other, _ := changed.Feature()
			if reflect.DeepEqual(f.Fields, other.Fields) {
				t.Fatal("changed device completion intent retained original fingerprint input")
			}
		})
	}
	if _, err := owner.originalCommand(r, [32]byte{}, "subject"); err == nil {
		t.Fatal("unverified child envelope accepted")
	}
}

func TestTrustedDeviceUseCommitCheckCannotSucceedWithoutNativeEffectCustody(t *testing.T) {
	r := deviceUseRequest(t)
	command, err := deviceUseCommandOwner(t).originalCommand(r, [32]byte{1}, "subject")
	if err != nil {
		t.Fatal(err)
	}
	p := &trustedDeviceUsePhase{command: command, applied: true}
	if err := p.CheckFeatureCommit(t.Context(), kernel.Work{}, command); err == nil {
		t.Fatal("applied flag replaced final same-Work native custody check")
	}
	result := MFATrustedDeviceUseResult{}
	result.Session.Token, _ = session.NewToken(32)
	clearDeviceUseDelivery(&result)
	if result.Session.Token != (session.Token{}) || result.CSRFToken != (session.CSRFToken{}) || result.TrustedDevice != (mfa.TrustedDeviceCredential{}) {
		t.Fatal("error cleanup retained original delivery custody")
	}
}

func TestTrustedDeviceUseExactOriginalSurvivesCurrentLookupKeyRotation(t *testing.T) {
	r, owner := deviceUseRequest(t), deviceUseCommandOwner(t)
	original, err := owner.originalCommand(r, [32]byte{1}, "subject")
	if err != nil {
		t.Fatal(err)
	}
	rotated := *owner.state()
	rotated.config.LookupKeys = maps.Clone(rotated.config.LookupKeys)
	key, err := session.NewTrustedDeviceLookupKey(2, bytes.Repeat([]byte{81}, 32))
	if err != nil {
		t.Fatal(err)
	}
	rotated.config.LookupKeys[2] = key
	rotated.config.CurrentKeyVersion = 2
	after := &passwordTrustedDeviceUseService{state: func() *passwordTrustedDeviceUseState { return &rotated }}
	retry, err := after.originalCommand(r, [32]byte{1}, "subject")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := original.Feature()
	got, _ := retry.Feature()
	if !reflect.DeepEqual(got, want) {
		t.Fatal("current lookup-key rotation changed exact retained original command intent")
	}
}
