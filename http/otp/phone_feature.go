package otphttp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewPhoneSigninFeature explicitly selects existing verified-phone SMS issuance,
// consuming signin and original code-free recovery under identity/phone. Each
// configuration must name the intended deployment and native owners. Selection
// validates and freezes them without IO; failure returns no partial feature.
// It selects neither pre-auth initiation nor session read/logout, enrollment,
// password signin, signup, reset, replacement or MFA continuation. Omission
// exposes no route, schema or capability. Combine other phone contributions
// under this same feature owner rather than registering duplicate owners.
func NewPhoneSigninFeature(send PhoneSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig) (identityhttp.Feature, error) {
	return NewPhoneSigninFeatureWithMiddleware(send, signin, recovery, nil)
}

// NewPhoneSigninFeatureWithMiddleware preserves each real typed pipeline and
// guarded response. Middleware cannot replace native original-flow authority
// or deliver credentials through issuance, denials or historical recovery.
func NewPhoneSigninFeatureWithMiddleware(send PhoneSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	start, err := NewPhoneSigninSendHandlerWithMiddleware(send, m)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newPhoneSigninFeature(signin, recovery, m, start, false, nil)
}

// NewPhoneSigninFeatureWithSendLocalization explicitly selects the combined
// phone profile with localized public Send errors and matching OpenAPI. It
// reuses SendLocalizationConfig's parameter-free identity.otp.send.<code>
// catalogs and bounded Accept-Language policy. Only Send JSON errors gain an
// optional message and Content-Language; shared-router plaintext denials,
// successful Send, consuming signin and historical recovery remain unchanged.
// No SMS template/delivery language, preference persistence or new credential
// authority is selected. Construction freezes catalogs without native IO.
func NewPhoneSigninFeatureWithSendLocalization(send PhoneSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig, config SendLocalizationConfig) (identityhttp.Feature, error) {
	return NewPhoneSigninFeatureWithSendLocalizationAndMiddleware(send, signin, recovery, config, nil)
}

// NewPhoneSigninFeatureWithSendLocalizationAndMiddleware retains each typed
// operation's original admission and guarded response through router rebinding.
// Middleware observes native attempted state, not commitment or delivery.
// Existing combined constructors remain machine-only and require no catalogs.
func NewPhoneSigninFeatureWithSendLocalizationAndMiddleware(send PhoneSigninSendConfig, signin SigninConfig, recovery SigninRecoveryConfig, config SendLocalizationConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	start, err := NewPhoneSigninSendHandlerWithLocalization(send, config)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	start, err = identityhttp.WithOperationMiddleware(start, m)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	return newPhoneSigninFeature(signin, recovery, m, start, true, nil)
}

func newPhoneSigninFeature(signin SigninConfig, recovery SigninRecoveryConfig, m []identityhttp.MiddlewareDescriptor, start http.Handler, localizeSend bool, localization *signinLocalization) (identityhttp.Feature, error) {
	finish, err := newSigninHandlerSelected(signin, m, true, localization)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	history, err := NewPhoneSigninRecoveryHandlerWithMiddleware(recovery, m)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	ids := []string{"identity.phone.send-signin", "identity.phone.signin", "identity.phone.signin.recover"}
	ops := make([]identityhttp.OperationDescriptor, 0, len(ids))
	for mode, handler := range []http.Handler{start, finish, history} {
		op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/phone", OperationID: ids[mode], Handler: handler, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 16384})
		if err != nil {
			return identityhttp.Feature{}, err
		}
		op.Wire, err = phoneSigninWireSelected(mode, ids[mode], localizeSend, localization != nil, signin.MFAContinuation)
		if err != nil {
			return identityhttp.Feature{}, err
		}
		// Issuance declares the shared original-flow and device schemes once.
		// The other closed operations only reference original-flow custody.
		if mode != 0 {
			op.Wire.SecuritySchemes = nil
		}
		ops = append(ops, op)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/phone", Operations: ops})
}

// Reuse the unchanged closed OTP wire shapes, not a second response protocol.
// Every call receives detached definitions. Phone selection specializes
// ownership, scheme names and the issuance identifier, never generic email.
func phoneSigninWireSelected(mode int, id string, localizeSend, localizeSignin, mfa bool) (*identityhttp.WireOperation, error) {
	wire := signinWireSelected(localizeSignin)
	if mode == 0 {
		wire = emailSigninSendWireSelected(localizeSend)
	} else if mode == 2 {
		wire = signinRecoveryWire()
	}
	var definition map[string]any
	if err := json.Unmarshal(wire.Definition, &definition); err != nil {
		return nil, fmt.Errorf("decode phone signin wire definition: %w", err)
	}
	if definition == nil {
		return nil, errors.New("decode phone signin wire definition: not an object")
	}
	definition["operationId"] = id
	// OpenAPI composition rejects duplicate component declarations even when
	// their cookies coincide. Keep phone's names/references separate so the
	// retained email feature can coexist; actual cookie custody is unchanged.
	names := map[string]string{"IdentityOTPOriginalFlow": "IdentityPhoneOTPOriginalFlow", "IdentityOTPBrowserDevice": "IdentityPhoneOTPBrowserDevice"}
	for _, raw := range definition["security"].([]any) {
		requirement := raw.(map[string]any)
		for old, renamed := range names {
			if value, ok := requirement[old]; ok {
				delete(requirement, old)
				requirement[renamed] = value
			}
		}
	}
	for i := range wire.SecuritySchemes {
		wire.SecuritySchemes[i].Name = names[wire.SecuritySchemes[i].Name]
	}
	if mode == 0 {
		definition["description"] = "Existing verified-phone SMS signin issuance only. Exact HTTPS tenant/Origin, original target-bound pre-auth flow/cookie, signed browser device and header Idempotency-Key are mandatory. The selected phone policy canonicalizes number; the native owner authenticates the original target/profile before issuance or indistinguishable suppression. Acceptance proves neither account existence nor delivery. No signup, MFA continuation, replacement remember policy, session or credential delivery."
		schema := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		schema["required"] = []string{"flowID", "number"}
		fields := schema["properties"].(map[string]any)
		delete(fields, "email")
		fields["number"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "writeOnly": true, "description": "Strict ASCII international E.164 or explicitly enabled national digits. The selected native profile, region and byte limit remain authoritative; input cannot select them."}
		if localizeSend {
			for _, raw := range definition["parameters"].([]any) {
				parameter := raw.(map[string]any)
				if parameter["name"] == "Accept-Language" {
					parameter["description"] = "Advisory preference for phone-signin Send public error text. Invalid, oversized or repeated fields use the configured default; no SMS delivery language is selected."
				}
			}
		}
	} else if mode == 1 {
		definition["description"] = "Existing verified-phone SMS-code signin, never password or email fallback. Original HTTPS tenant/Origin and target-bound flow/cookie are mandatory. Original Send selects the canonical profiled phone and remember policy. Shared IP then original-source admission precedes one atomic consuming native call. Native current account/phone/factor authority must permit this profile; only fresh committed success delivers session and synchronizer headers. Unknown outcomes never retry. No replacement number, user or remember policy."
	} else {
		definition["description"] = "Code-free original phone SMS signin history, not authentication. Exact original HTTPS tenant/Origin, flow cookie and retained recovery correlation are mandatory; no code, idempotency key, replacement number/user or remember policy. One bounded native historical read uses the distinct recovery action and current disclosure policy. No comparison, debit, execution retry, renewed custody or credential delivery. Unknown remains unknown."
	}
	if mfa && mode != 0 {
		phoneSigninChallengeWire(definition, mode == 1)
	}
	encoded, err := json.Marshal(definition)
	if err != nil {
		return nil, fmt.Errorf("encode phone signin wire definition: %w", err)
	}
	wire.Definition = encoded
	return wire, nil
}

// phoneSigninChallengeWire adds the selected TOTP challenge-only outcome. The
// consuming operation reveals the continuation proof once in X-MFA-Token;
// history reports the same frozen metadata without any proof.
func phoneSigninChallengeWire(definition map[string]any, consuming bool) {
	reply := definition["responses"].(map[string]any)["200"].(map[string]any)
	content := reply["content"].(map[string]any)["application/json"].(map[string]any)
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	challenge := map[string]any{"type": "object", "additionalProperties": false,
		"required": []string{"signedIn", "commandID", "commitOutcome", "recovery", "challengeRequired", "challengeID", "challengeMethod", "challengeExpiresAt"},
		"properties": map[string]any{"signedIn": map[string]any{"const": false}, "commandID": id, "commitOutcome": map[string]any{"const": "committed"}, "recovery": map[string]any{"type": "object"},
			"challengeRequired": map[string]any{"const": true}, "challengeID": id, "challengeMethod": map[string]any{"const": "totp"}, "challengeExpiresAt": map[string]any{"type": "string", "format": "date-time"}}}
	if schema, ok := content["schema"].(map[string]any); ok {
		if variants, ok := schema["oneOf"].([]any); ok {
			schema["oneOf"] = append(variants, challenge)
		} else {
			content["schema"] = map[string]any{"oneOf": []any{schema, challenge}}
		}
	}
	if consuming {
		headers, _ := reply["headers"].(map[string]any)
		if headers == nil {
			headers = map[string]any{}
			reply["headers"] = headers
		}
		headers["X-MFA-Token"] = map[string]any{"description": "Reveal-once original TOTP continuation proof, only for a fresh challenge-only commitment; never with the session cookie or X-CSRF-Token, on retry, recovery or failed delivery.", "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 4096}}
		definition["description"] = definition["description"].(string) + " With MFA selected, a recipient with confirmed TOTP instead commits a challenge-only result: challenge metadata plus X-MFA-Token, and no session or synchronizer until TOTP completion."
	} else {
		definition["description"] = definition["description"].(string) + " With MFA selected, a committed challenge-only primary reports its frozen challenge metadata and never the proof."
	}
}
