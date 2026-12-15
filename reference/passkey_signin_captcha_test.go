package reference

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	native "github.com/faustbrian/go-passkey/postgres"
)

func TestPasskeySigninCaptchaRetainsGraphLifetime(t *testing.T) {
	for name, owner := range map[string]*PasskeyService{
		"nil": nil, "zero": {},
		"unselected":    {state: &storeState{features: &featureState{composed: true, ready: true}}},
		"uninitialized": {state: &storeState{features: &featureState{composed: true, passkey: &passkeyState{tenant: "tenant"}}}},
		"closed":        {state: &storeState{closed: true, features: &featureState{composed: true, ready: true, passkey: &passkeyState{tenant: "tenant"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if result, err := owner.SigninWithCaptcha(t.Context(), native.SigninCompletion{}, []byte("opaque-response")); err == nil || result.Session.Token != (session.Token{}) {
				t.Fatal("unadmitted identified CAPTCHA returned a session")
			}
			if result, err := owner.DiscoverableSigninWithCaptcha(t.Context(), native.DiscoverableSigninCompletion{}, []byte("opaque-response")); err == nil || result.Session.Token != (session.Token{}) {
				t.Fatal("unadmitted discoverable CAPTCHA returned a session")
			}
			if owner != nil && owner.state != nil && owner.state.active != 0 {
				t.Fatal("CAPTCHA denial leaked graph admission")
			}
		})
	}
}

func TestPasskeySigninCaptchaSelectionKeepsOriginalPolicyAndSiblingActions(t *testing.T) {
	original, _ := routerPolicy(t)
	for _, durable := range []bool{false, true} {
		c := StoreConfiguration{OTP: &OTPSendConfiguration{}, Delivery: &DeliveryConfiguration{}, Session: &SessionConfiguration{}, Passkey: &PasskeyConfiguration{
			Flow:      session.PreAuthIssuerConfig{Action: string(passkeySigninCaptchaAction)},
			Protected: riskpg.Config{CommandCounters: &risk.CommandCounterPolicyConfig{Policy: original}},
			TOTP:      &PasskeyTOTPConfiguration{Completion: MagicLinkTOTPConfiguration{Counters: riskpg.Config{CommandCounters: &risk.CommandCounterPolicyConfig{Policy: original}}}},
		}}
		c.MFAEnrollment = &MFAEnrollmentConfiguration{}
		c.MFAEnrollment.Native.Counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: original}
		c.Velocity.Native.Policy = original
		if durable {
			c.DurableAdmission = &DurableAdmissionConfiguration{Policy: original}
		}
		selected, err := selectPasskeySigninCaptchaRisk(c, original)
		if err != nil {
			t.Fatal(err)
		}
		policy := selected.Velocity.Native.Policy
		if durable {
			policy = selected.DurableAdmission.Policy
			if c.DurableAdmission.Policy != original {
				t.Fatal("selection mutated borrowed durable policy")
			}
		}
		if policy == original || c.Velocity.Native.Policy != original {
			t.Fatal("selection reused or mutated original policy")
		}
		if c.Passkey.Protected.CommandCounters.Policy != original || selected.Passkey.Protected.CommandCounters.Policy != policy {
			t.Fatal("selection lost shared protected counter custody or mutated borrowed configuration")
		}
		if c.Passkey.TOTP.Completion.Counters.CommandCounters.Policy != original || selected.Passkey.TOTP.Completion.Counters.CommandCounters.Policy != policy ||
			c.MFAEnrollment.Native.Counters.CommandCounters.Policy != original || selected.MFAEnrollment.Native.Counters.CommandCounters.Policy != policy {
			t.Fatal("selection lost already-shared MFA policy custody or mutated borrowed configuration")
		}
		for _, action := range []risk.Action{passkeySigninCaptchaAction, "identity.passkey.signin-options", "identity.password.signin", "identity.passkey.register-verify"} {
			before, beforeErr := original.Admit(action)
			after, afterErr := policy.Admit(action)
			if beforeErr != nil || afterErr != nil || before.PolicyVersion != after.PolicyVersion {
				t.Fatal("selection changed admission version", action)
			}
			if action == passkeySigninCaptchaAction {
				if !slices.Contains(after.Profile.RequiredSignals, "captcha") {
					t.Fatal("selected completion did not require CAPTCHA")
				}
			} else if !slices.Equal(before.Profile.RequiredSignals, after.Profile.RequiredSignals) {
				t.Fatal("selection changed sibling admission", action)
			}
		}
	}
}

func TestPasskeySigninCaptchaCarriesOnlyOriginalSharedPoliciesAfterSignupSelection(t *testing.T) {
	original, _ := routerPolicy(t)
	foreign, _ := routerPolicy(t)
	base, err := original.WithPasswordSignupCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []risk.Policy{original, foreign} {
		c := StoreConfiguration{OTP: &OTPSendConfiguration{}, Delivery: &DeliveryConfiguration{}, Session: &SessionConfiguration{}, Passkey: &PasskeyConfiguration{
			Flow:      session.PreAuthIssuerConfig{Action: string(passkeySigninCaptchaAction)},
			Protected: riskpg.Config{CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy}},
			TOTP:      &PasskeyTOTPConfiguration{Completion: MagicLinkTOTPConfiguration{Counters: riskpg.Config{CommandCounters: &risk.CommandCounterPolicyConfig{Policy: policy}}}},
		}}
		c.Velocity.Native.Policy = base
		c.MFAEnrollment = &MFAEnrollmentConfiguration{}
		c.MFAEnrollment.Native.Counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: policy}
		selected, err := selectPasskeySigninCaptchaRisk(c, original)
		if err != nil {
			t.Fatal(err)
		}
		want := selected.Velocity.Native.Policy
		if policy == foreign {
			want = foreign
		}
		if selected.Passkey.Protected.CommandCounters.Policy != want || selected.Passkey.TOTP.Completion.Counters.CommandCounters.Policy != want || selected.MFAEnrollment.Native.Counters.CommandCounters.Policy != want {
			t.Fatal("CAPTCHA policy carry lost original custody or adopted an equivalent foreign policy")
		}
		if c.Passkey.Protected.CommandCounters.Policy != policy || c.Passkey.TOTP.Completion.Counters.CommandCounters.Policy != policy || c.MFAEnrollment.Native.Counters.CommandCounters.Policy != policy {
			t.Fatal("chained selection mutated borrowed policy custody")
		}
		for _, extend := range []func(risk.Policy) (risk.Policy, error){risk.Policy.WithPasswordSignupCaptcha, risk.Policy.WithPasskeySigninCaptcha} {
			retained, err := extend(selected.Velocity.Native.Policy)
			if err != nil || retained != selected.Velocity.Native.Policy {
				t.Fatal("passkey selection lost an already-selected original CAPTCHA profile", err)
			}
		}
	}
}

func TestPasskeySigninCaptchaRejectsUnselectedAndForeignReplayCustody(t *testing.T) {
	original, _ := routerPolicy(t)
	selected, err := original.WithPasskeySigninCaptcha()
	if err != nil {
		t.Fatal(err)
	}
	replayKey, _ := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{1}, 32))
	evidenceKey, _ := risk.NewEvidenceKey(1, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32))
	c := PasskeySigninCaptchaConfiguration{
		ConfigurationID: "passkey-captcha-v1", Schema: "captcha_store", CurrentEnvelopeKey: "fixture",
		EnvelopeKeys: map[string][]byte{"fixture": bytes.Repeat([]byte{4}, 32)},
		Replay:       risk.CaptchaReplayPolicyConfig{Provider: "hcaptcha", Site: "selected-site", APIProfile: "siteverify/publisher_pro", ConfigurationVersion: "profile-v1", MaxTokenBytes: 1024, Keys: []risk.CaptchaReplayKey{replayKey}},
		Issuer: risk.CaptchaEvidenceIssuerConfig{API: "siteverify", Version: "2026-08-11", Tier: "publisher_pro", Hostnames: []string{"auth.example.invalid"}, Capabilities: risk.CaptchaCapabilities{Hostname: true, ChallengeTime: true}, Lifetime: time.Minute, ChallengeMaxAge: time.Minute, Timeout: time.Second, Keys: []risk.EvidenceKey{evidenceKey}, Clock: time.Now,
			Verify: func(context.Context, risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
				t.Fatal("composition called the CAPTCHA provider")
				return risk.CaptchaObservation{}, risk.ErrInvalidEvidenceRequest
			}},
	}
	if result, err := c.compose(original, nil); err == nil || result.Repository != nil {
		t.Fatal("unselected policy gained CAPTCHA authority")
	}
	if result, err := c.compose(selected, nil); err != nil || result.Repository == nil || result.Issuer.Executor != nil {
		t.Fatal("selected configuration missing native execution custody", err)
	}
	signup := PasswordSignupCaptchaConfiguration(c)
	signup.Schema = "foreign_captcha_store"
	if result, err := c.compose(selected, &signup); err == nil || result.Repository != nil {
		t.Fatal("co-selected CAPTCHA admitted a separate replay store")
	}
	if _, err := json.Marshal(c); err == nil {
		t.Fatal("CAPTCHA configuration serialized")
	}
	if got := fmt.Sprintf("%#v", c); got != "reference.PasskeySigninCaptchaConfiguration(redacted)" {
		t.Fatal("CAPTCHA configuration disclosed provider material")
	}
	for _, config := range []StoreConfiguration{{}, {Passkey: &PasskeyConfiguration{}}, {Session: &SessionConfiguration{}, Passkey: &PasskeyConfiguration{Flow: session.PreAuthIssuerConfig{Action: "identity.password.signin"}}}} {
		if stores, err := ComposeStoresWithPasskeySigninCaptcha(config, ReferenceDependencies{}, c); err == nil || stores.state != nil {
			t.Fatal("CAPTCHA invented or changed the original native signin owner")
		}
	}
}

func TestPasskeySigninCaptchaWirePreservesBothModesAndResponsePrecision(t *testing.T) {
	const object = `{"type":"object","additionalProperties":false,"required":["mode","flowID"],"properties":{"mode":{"const":"identified"},"flowID":{"type":"string"}}}`
	for _, schema := range []string{object, `{"oneOf":[` + object + `,` + object + `]}`} {
		original := &identityhttp.WireOperation{Definition: []byte(`{"operationId":"identity.passkey.signin-verify","responses":{"200":{"maximum":18446744073709551614}},"requestBody":{"required":true,"content":{"application/json":{"schema":` + schema + `}}}}`)}
		before := bytes.Clone(original.Definition)
		selected, err := passkeySigninCaptchaWire(original)
		if err != nil || !bytes.Equal(original.Definition, before) {
			t.Fatal("CAPTCHA mutated the leaf's borrowed operation", err)
		}
		var prior, current map[string]json.RawMessage
		if json.Unmarshal(before, &prior) != nil || json.Unmarshal(selected.Definition, &current) != nil || !bytes.Equal(prior["responses"], current["responses"]) || !bytes.Equal(prior["operationId"], current["operationId"]) {
			t.Fatal("CAPTCHA changed response numbers or operation authority")
		}
		var body struct {
			Content map[string]struct{ Schema json.RawMessage }
		}
		if json.Unmarshal(current["requestBody"], &body) != nil {
			t.Fatal("selected request contract absent")
		}
		var request struct{ OneOf []json.RawMessage }
		wire := body.Content["application/json"].Schema
		if json.Unmarshal(wire, &request) != nil {
			t.Fatal("selected request contract invalid")
		}
		variants := request.OneOf
		if len(variants) == 0 {
			variants = []json.RawMessage{wire}
		}
		for _, variant := range variants {
			var object struct {
				Required   []string
				Properties map[string]struct {
					WriteOnly            bool
					MinLength, MaxLength int
				}
			}
			if json.Unmarshal(variant, &object) != nil || !slices.Contains(object.Required, "captchaToken") || !slices.Contains(object.Required, "flowID") {
				t.Fatal("selected mode lost original flow or CAPTCHA requirement")
			}
			token := object.Properties["captchaToken"]
			if !token.WriteOnly || token.MinLength != 1 || token.MaxLength != 8192 {
				t.Fatal("selected CAPTCHA lost opaque token bounds")
			}
		}
	}
}

func TestPasskeySigninCaptchaRejectsProfilesThatDoNotComposeItsOwner(t *testing.T) {
	for _, edit := range []func(*StoreConfiguration){
		func(c *StoreConfiguration) { c.Passkey.Standalone = &PasskeyStandaloneConfiguration{} },
		func(c *StoreConfiguration) { c.OTP = nil },
		func(c *StoreConfiguration) { c.Delivery = nil },
		func(c *StoreConfiguration) { c.ProviderDiscovery = &ProviderDiscoveryConfiguration{} },
		func(c *StoreConfiguration) { c.OAuthWorkload = &OAuthWorkloadConfiguration{} },
	} {
		c := StoreConfiguration{OTP: &OTPSendConfiguration{}, Delivery: &DeliveryConfiguration{}, Session: &SessionConfiguration{}, Passkey: &PasskeyConfiguration{Flow: session.PreAuthIssuerConfig{Action: string(passkeySigninCaptchaAction)}}}
		edit(&c)
		if err := validatePasskeySigninCaptchaSelection(c); err == nil {
			t.Fatal("CAPTCHA selected a graph that bypasses its real native owner")
		}
	}
}
