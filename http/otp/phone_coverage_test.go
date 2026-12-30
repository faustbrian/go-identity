package otphttp_test

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
)

func TestPhoneSendRefusesAnUncanonicalNumberBeforeTheOwner(t *testing.T) {
	c, owner, r := phoneSendLocalizationFixture(t)
	h, err := otphttp.NewPhoneSigninSendHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"flowID":"AQEBAQEBAQEBAQEBAQEBAQ","number":"not a number"}`
	r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
	status, out, _ := serveSend(t, h, r)
	if status != 400 || out.Error != "invalid_request" || out.CommitOutcome != "none" || out.CommandID != "" || owner.sends != 0 {
		t.Fatal("an uncanonical phone number reached the owner", status, out)
	}
}

func TestPhoneConstructorsRefuseIncompleteConfiguration(t *testing.T) {
	f := phoneFeatureLocalizationSetup(t)
	for i, edit := range []func(*otphttp.PhoneSigninSendConfig){
		func(c *otphttp.PhoneSigninSendConfig) { c.Service = nil },
		func(c *otphttp.PhoneSigninSendConfig) { c.Policy = nil },
	} {
		bad := f.send
		edit(&bad)
		if h, err := otphttp.NewPhoneSigninSendHandler(bad); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete phone send configuration was admitted", i, err)
		}
		if _, err := otphttp.NewPhoneSigninFeatureWithMiddleware(bad, f.signin, f.recovery, nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete phone send configuration selected the feature", i, err)
		}
		if _, err := otphttp.NewPhoneSigninFeatureWithLocalizationAndMiddleware(bad, f.signin, f.recovery, signinLocalization(t), nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete phone send configuration selected the localized feature", i, err)
		}
		if _, err := otphttp.NewPhoneSigninFeatureWithSendAndSigninLocalizationAndMiddleware(bad, f.signin, f.recovery, sendLocalization(t), signinLocalization(t), nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
			t.Fatal("incomplete phone send configuration selected the doubly localized feature", i, err)
		}
	}
	signin := f.signin
	signin.Service = nil
	if _, err := otphttp.NewPhoneSigninFeature(f.send, signin, f.recovery); err == nil {
		t.Fatal("an incomplete consuming signin selected the phone feature")
	}
	recovery := f.recovery
	recovery.Service = nil
	if _, err := otphttp.NewPhoneSigninFeature(f.send, f.signin, recovery); err == nil {
		t.Fatal("an incomplete recovery selected the phone feature")
	}
	invalid := []identityhttp.MiddlewareDescriptor{{}}
	if _, err := otphttp.NewPhoneSigninFeatureWithSendLocalizationAndMiddleware(f.send, f.signin, f.recovery, sendLocalization(t), invalid); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid middleware descriptor selected the send-localized phone feature", err)
	}
	if h, err := otphttp.NewPhoneSigninHandlerWithLocalization(f.signin, otphttp.SigninLocalizationConfig{}); h != nil || err == nil {
		t.Fatal("an empty signin localization built the phone handler")
	}
	if _, err := otphttp.NewPhoneSigninFeatureWithSendAndSigninLocalizationAndMiddleware(f.send, f.signin, f.recovery, otphttp.SendLocalizationConfig{}, signinLocalization(t), nil); !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an empty send localization selected the doubly localized feature", err)
	}
	if _, err := otphttp.NewPhoneSigninFeatureWithSendAndSigninLocalizationAndMiddleware(f.send, f.signin, f.recovery, sendLocalization(t), otphttp.SigninLocalizationConfig{}, nil); err == nil {
		t.Fatal("an empty signin localization selected the doubly localized feature")
	}
}

// phoneOperationWire decodes the selected phone operation's definition.
func phoneOperationWire(t *testing.T, feature identityhttp.Feature, id string) map[string]any {
	t.Helper()
	for _, op := range feature.Operations() {
		if op.Record.OperationID != id {
			continue
		}
		var definition map[string]any
		if op.Wire == nil || json.Unmarshal(op.Wire.Definition, &definition) != nil {
			t.Fatal("phone operation has no wire object", id)
		}
		return definition
	}
	t.Fatal("phone operation was not selected", id)
	return nil
}

func TestPhoneSigninWireDeclaresTheSelectedMFAChallenge(t *testing.T) {
	const consumingSuffix = " With MFA selected, a recipient with confirmed TOTP instead commits a challenge-only result: challenge metadata plus X-MFA-Token, and no session or synchronizer until TOTP completion."
	const historySuffix = " With MFA selected, a committed challenge-only primary reports its frozen challenge metadata and never the proof."
	for _, localized := range []bool{false, true} {
		f := phoneFeatureLocalizationSetup(t)
		plain := func() identityhttp.Feature {
			t.Helper()
			var feature identityhttp.Feature
			var err error
			if localized {
				feature, err = otphttp.NewPhoneSigninFeatureWithLocalization(f.send, f.signin, f.recovery, signinLocalization(t))
			} else {
				feature, err = otphttp.NewPhoneSigninFeature(f.send, f.signin, f.recovery)
			}
			if err != nil {
				t.Fatal(err)
			}
			return feature
		}
		before := plain()
		f.signin.MFAContinuation = true
		after := plain()
		if send := phoneOperationWire(t, after, "identity.phone.send-signin"); send["description"] != phoneOperationWire(t, before, "identity.phone.send-signin")["description"] {
			t.Fatal("MFA selection changed the phone send wire")
		}
		for _, id := range []string{"identity.phone.signin", "identity.phone.signin.recover"} {
			consuming := id == "identity.phone.signin"
			old, selected := phoneOperationWire(t, before, id), phoneOperationWire(t, after, id)
			suffix := historySuffix
			if consuming {
				suffix = consumingSuffix
			}
			if selected["description"] != old["description"].(string)+suffix {
				t.Fatal("phone MFA wire description changed", id, localized, selected["description"])
			}
			reply := selected["responses"].(map[string]any)["200"].(map[string]any)
			oldReply := old["responses"].(map[string]any)["200"].(map[string]any)
			schema := reply["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			oldSchema := oldReply["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
			variants, _ := schema["oneOf"].([]any)
			expected := []any{oldSchema}
			if oldVariants, ok := oldSchema["oneOf"].([]any); ok {
				expected = oldVariants
			}
			if len(variants) != len(expected)+1 {
				t.Fatal("phone MFA wire did not add exactly one challenge variant", id, localized, len(variants), len(expected))
			}
			for n := range expected {
				a, _ := json.Marshal(variants[n])
				b, _ := json.Marshal(expected[n])
				if string(a) != string(b) {
					t.Fatal("phone MFA wire changed an existing variant", id, localized, n)
				}
			}
			challenge := variants[len(variants)-1].(map[string]any)
			required, _ := json.Marshal(challenge["required"])
			properties := challenge["properties"].(map[string]any)
			if challenge["additionalProperties"] != false || string(required) != `["signedIn","commandID","commitOutcome","recovery","challengeRequired","challengeID","challengeMethod","challengeExpiresAt"]` ||
				properties["signedIn"].(map[string]any)["const"] != false || properties["challengeRequired"].(map[string]any)["const"] != true || properties["challengeMethod"].(map[string]any)["const"] != "totp" || properties["commitOutcome"].(map[string]any)["const"] != "committed" {
				t.Fatal("phone MFA challenge variant changed", id, localized, string(required))
			}
			headers, _ := reply["headers"].(map[string]any)
			token, present := headers["X-MFA-Token"].(map[string]any)
			if present != consuming {
				t.Fatal("phone MFA token header declared on the wrong operation", id, localized)
			}
			if consuming {
				limits := token["schema"].(map[string]any)
				if limits["type"] != "string" || limits["minLength"] != float64(1) || limits["maxLength"] != float64(4096) {
					t.Fatal("phone MFA token header schema changed", limits)
				}
				oldHeaders, _ := oldReply["headers"].(map[string]any)
				if len(headers) != len(oldHeaders)+1 {
					t.Fatal("phone MFA wire replaced existing reply headers", len(headers), len(oldHeaders))
				}
			}
		}
	}
}
