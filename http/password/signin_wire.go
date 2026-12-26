package passwordhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// NewSigninFeature selects only browser password signin and its concrete wire
// contract. Omission exposes no route or metadata. Use NewFeature when composing
// sibling password operations under the same owner; no global registration.
func NewSigninFeature(c SigninConfig) (identityhttp.Feature, error) {
	return NewFeatureWithMiddleware(FeatureConfig{Signin: &c}, nil)
}

// NewSigninFeatureWithLocalization selects browser email password signin with
// additive localized error messages. Successful responses remain unchanged.
func NewSigninFeatureWithLocalization(c SigninConfig, config SigninLocalizationConfig) (identityhttp.Feature, error) {
	return NewFeatureWithSigninLocalization(FeatureConfig{Signin: &c}, config)
}

// NewSigninFeatureWithMiddleware selects the real frozen native phases.
// Router rebinding preserves original credential and response custody.
func NewSigninFeatureWithMiddleware(c SigninConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.Feature, error) {
	return NewFeatureWithMiddleware(FeatureConfig{Signin: &c}, m)
}

func signinOperation(c SigninConfig, m []identityhttp.MiddlewareDescriptor) (identityhttp.OperationDescriptor, error) {
	return signinOperationProfile(c, m, emailSigninProfile)
}
func signinOperationProfile(c SigninConfig, m []identityhttp.MiddlewareDescriptor, profile signinProfile) (identityhttp.OperationDescriptor, error) {
	return signinOperationProfileSelected(c, m, profile, nil, nil, nil)
}

func signinOperationProfileSelected(c SigninConfig, m []identityhttp.MiddlewareDescriptor, profile signinProfile, localization *signinLocalization, csrfCookie *session.CSRFCookiePolicy, captcha captchaSigninService) (identityhttp.OperationDescriptor, error) {
	owner, action := identityhttp.ModuleID("identity/password"), "identity.password.signin"
	if profile == usernameSigninProfile {
		owner, action = "identity/username", "identity.username.signin"
	} else if profile == phoneSigninProfile {
		owner, action = "identity/phone", "identity.phone.password-signin"
	}
	h, err := newSigninHandlerSelected(c, m, profile, localization, csrfCookie, captcha)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: owner, OperationID: action, Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFExactOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: signinMaximumResponseBytes})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = signinWireProfileSelected(c, profile, localization != nil, csrfCookie, captcha != nil)
	return op, nil
}

func signinWire(c SigninConfig) *identityhttp.WireOperation {
	return signinWireProfile(c, emailSigninProfile)
}
func signinWireProfile(c SigninConfig, profile signinProfile) *identityhttp.WireOperation {
	return signinWireProfileSelected(c, profile, false, nil, false)
}

func signinWireProfileSelected(c SigninConfig, profile signinProfile, localized bool, csrfCookie *session.CSRFCookiePolicy, requireCaptcha bool) *identityhttp.WireOperation {
	text := func(max any) any { return map[string]any{"type": "string", "minLength": 1, "maxLength": max} }
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	recovery := object([]string{"commandID", "tenantID", "flowID", "actorID", "actorKind"}, map[string]any{"commandID": id, "tenantID": text(256), "flowID": id, "actorID": text(256), "actorKind": map[string]any{"const": "service-account"}})
	codes := map[string]any{"type": "string", "enum": signinPublicErrorCodes}
	trustedDevice := selectedTrustedDeviceSignin(c.Service) != nil
	success := object([]string{"signedIn", "commandID", "sessionID", "commitOutcome", "recovery"}, map[string]any{"signedIn": map[string]any{"const": true}, "commandID": id, "sessionID": text(128), "commitOutcome": map[string]any{"const": "committed"}, "recovery": recovery})
	attempt := object([]string{"signedIn", "commitOutcome", "error"}, map[string]any{"signedIn": map[string]any{"const": false}, "commandID": id, "sessionID": text(128), "commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}, "recovery": recovery, "error": codes})
	attempt["dependentRequired"] = map[string]any{"commandID": []string{"recovery"}, "recovery": []string{"commandID"}}
	failureSchemas := []any{object([]string{"error"}, map[string]any{"error": codes}), attempt}
	if trustedDevice {
		// A reported device command is not the password primary and cannot
		// be used with the password-only recovery record.
		failedDevice := object([]string{"signedIn", "commandID", "commitOutcome", "error"}, map[string]any{
			"signedIn": map[string]any{"const": false}, "commandID": id, "commitOutcome": attempt["properties"].(map[string]any)["commitOutcome"], "error": codes,
		})
		if localized {
			failedDevice["properties"].(map[string]any)["message"] = text(8192)
		}
		failureSchemas = append(failureSchemas, failedDevice)
	}
	failure := map[string]any{"oneOf": failureSchemas}
	response := func(schema any) map[string]any {
		return map[string]any{"description": "No-store/nosniff original command metadata. Recovery is not permission or retry. No credentials in JSON or response trailers.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	if c.MFAContinuation {
		challenge := object([]string{"signedIn", "commandID", "commitOutcome", "recovery", "challengeRequired", "challengeID", "challengeMethod", "challengeExpiresAt"}, map[string]any{"signedIn": map[string]any{"const": false}, "commandID": id, "commitOutcome": map[string]any{"const": "committed"}, "recovery": recovery, "challengeRequired": map[string]any{"const": true}, "challengeID": id, "challengeMethod": map[string]any{"const": "totp"}, "challengeExpiresAt": map[string]any{"type": "string", "format": "date-time"}})
		successSchemas := []any{success, challenge}
		if trustedDevice {
			successSchemas = append(successSchemas, object([]string{"signedIn", "commandID", "sessionID", "commitOutcome"}, map[string]any{
				"signedIn": map[string]any{"const": true}, "commandID": id, "sessionID": text(128), "commitOutcome": map[string]any{"const": "committed"},
			}))
		}
		responses["200"] = response(map[string]any{"oneOf": successSchemas})
		responses["200"].(map[string]any)["headers"] = map[string]any{"X-MFA-Token": map[string]any{"description": "Reveal-once original continuation proof, delivered only for fresh challenge-only commitment; never with session cookie/CSRF, on retry or failed delivery.", "schema": text(4096)}}
	}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	plain := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = plain
	responses["408"] = map[string]any{"description": "Canceled during shared origin admission; no native work.", "content": map[string]any{"text/plain": plain}}
	responses["200"].(map[string]any)["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Original fresh session, Secure/HttpOnly/host-only/Path=/ and explicit Lax or Strict; never replay or error.", "schema": text(4096)}, "X-CSRF-Token": map[string]any{"description": "Original session-bound synchronizer; never log or place in JSON.", "schema": text(256)}}
	if profile == emailSigninProfile && c.LastLoginMethod != nil {
		cookies := responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)
		cookies["description"] = "Original session cookie and a separate optional host-only last-login method cookie for a fresh direct password commit. The display hint never accompanies a failed, partial or replayed signin. Do not combine the two Set-Cookie fields."
	}
	if csrfCookie != nil {
		attributes, _ := csrfCookie.DeletionAttributes()
		cookies := responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)
		cookies["description"] = cookies["description"].(string) + " A separate " + attributes.Name + " Secure, host-only, Path=/, browser-readable cookie carries exactly the original X-CSRF-Token value with the original Remember lifetime and explicit SameSite. It is not the session bearer. Never delivered on challenge, replay, error or cancellation. Keep each Set-Cookie field separate."
	}
	if c.MFAContinuation {
		responses["200"].(map[string]any)["headers"].(map[string]any)["X-MFA-Token"] = map[string]any{"description": "Reveal-once original continuation proof only for fresh challenge-only commitment; never with session cookie/CSRF.", "schema": text(4096)}
	}
	if c.RequiredPasswordChange {
		selected := responses["200"].(map[string]any)
		content := selected["content"].(map[string]any)["application/json"].(map[string]any)
		ordinary := content["schema"].(map[string]any)
		required := object([]string{"signedIn", "commandID", "commitOutcome", "recovery", "passwordChangeRequired", "passwordChangeID", "passwordChangeExpiresAt"}, map[string]any{
			"signedIn": map[string]any{"const": false}, "commandID": id, "commitOutcome": map[string]any{"const": "committed"}, "recovery": recovery,
			"passwordChangeRequired": map[string]any{"const": true}, "passwordChangeID": id, "passwordChangeExpiresAt": map[string]any{"type": "string", "format": "date-time"},
		})
		if union, ok := ordinary["oneOf"].([]any); ok {
			ordinary["oneOf"] = append(union, required)
		} else {
			content["schema"] = map[string]any{"oneOf": []any{ordinary, required}}
		}
		selected["headers"].(map[string]any)["X-Password-Change-Token"] = map[string]any{"description": "Original reveal-once browser-bound password-change capability only for fresh required-change commitment; never with session, CSRF, MFA token or JSON proof.", "schema": text(16384)}
	}
	for _, status := range []string{"409", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Known bounded whole seconds; does not authorize resubmitting secrets after ambiguity.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	request := object([]string{"flowID", "identifier", "password", "callbackURL"}, map[string]any{"flowID": id, "identifier": text(1024), "password": map[string]any{"type": "string", "minLength": 1, "maxLength": min(c.Network.Limits.MaximumDecodedBytes, uint64(1<<20)), "writeOnly": true}, "callbackURL": map[string]any{"type": "string", "maxLength": 2048}, "remember": map[string]any{"type": "boolean"}})
	if requireCaptcha {
		request["properties"].(map[string]any)["captchaToken"] = map[string]any{
			"type": "string", "minLength": 1, "maxLength": min(c.Network.Limits.MaximumDecodedBytes, uint64(resetRequestCaptchaMaximumTokenBytes)), "writeOnly": true,
			"description": "Exact provider response for selected native CAPTCHA signin admission. At most 8192 UTF-8 bytes; never log or return it. Provider verification, action binding, one-use evidence and original pre-auth consumption remain native-owned.",
		}
	}
	definition := map[string]any{"operationId": "identity.password.signin", "description": "Selected verified-email single-factor browser password profile; MFA continuation remains unavailable and native factor policy must deny rather than downgrade. Original pre-auth cookie/flowID, exact HTTPS tenant/Origin, callback and remember choice; signed device supplies correlation only. IP admission precedes native normalization/custody, then shared identifier budget and one non-keyed native signin. No Authorization, retry key, query, trailers, client identity or credential alternative. Only fresh error-free known commit delivers original session and synchronizer; ambiguity retains password-free recovery without retry or renewal.", "security": []any{map[string]any{"PasswordSigninOriginalFlow": []string{}, "PasswordSigninBrowserDevice": []string{}}}, "parameters": []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": text(2048)}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}}, "responses": responses}
	prefix := "Password"
	if profile == usernameSigninProfile {
		prefix = "Username"
		request["required"] = []string{"flowID", "username", "password", "callbackURL"}
		properties := request["properties"].(map[string]any)
		delete(properties, "identifier")
		properties["username"] = text(128)
		definition["operationId"] = "identity.username.signin"
		definition["description"] = "Explicit username/password browser signin with its original username-signin flow/cookie, mapped HTTPS tenant/Origin, signed device and remember choice. Native canonicalization supplies the shared rate identity; unknown, wrong, invalid and unverified names do not disclose accounts. Current authoritative MFA must be known empty; no factor fallback is selected. Only fresh known commitment delivers the original session cookie and synchronizer. Ambiguity and recovery never redeliver credentials or renew proof."
		definition["security"] = []any{map[string]any{"UsernameSigninOriginalFlow": []string{}, "UsernameSigninBrowserDevice": []string{}}}
	}
	if profile == phoneSigninProfile {
		prefix = "PhonePassword"
		request["required"] = []string{"flowID", "phoneNumber", "password", "callbackURL"}
		properties := request["properties"].(map[string]any)
		delete(properties, "identifier")
		properties["phoneNumber"] = text(1024)
		definition["operationId"] = "identity.phone.password-signin"
		definition["description"] = "Explicit verified-phone/password browser signin. The original phone-password pre-auth flow must already bind this exact canonical phone target under the native owner's keyed policy; retargeting denies before identifier rate, lookup or comparison. Exact HTTPS tenant/Origin, callback, remember and signed device remain mandatory. Current native account, stored phone profile, credential and known-empty-factor authority are decisive; enrolled or unknown factors deny, never fall back. Only fresh known commitment delivers the original session cookie and synchronizer; ambiguous or historical recovery does not redeliver credentials."
		definition["security"] = []any{map[string]any{"PhonePasswordSigninOriginalFlow": []string{}, "PhonePasswordSigninBrowserDevice": []string{}}}
	}
	if requireCaptcha {
		request["required"] = append(request["required"].([]string), "captchaToken")
	}
	if c.MFAContinuation {
		definition["description"] = "Explicit password-first MFA selection. Original flow/cookie, mapped HTTPS tenant/Origin, callback, remember and signed device remain mandatory. Correct password commits either the selected single-factor session or a challenge-only X-MFA-Token; partial authentication cannot issue a session. Native current factor/risk/credential authority is decisive. Replay, ambiguity, errors, cancellation and expired response commitment withhold credentials. Recovery preserves original metadata without proof redelivery."
		if profile == phoneSigninProfile {
			definition["description"] = "Explicit verified-phone/password-first MFA selection retains the exact original target-bound phone-password flow, browser/device custody and remember choice. Current phone, credential and factor authority are native. Correct password commits either an authoritative known-empty-factor session or a challenge-only X-MFA-Token, completed only through the phone-password variants. No session or synchronizer accompanies the challenge. Ambiguity, replay, cancellation, errors and expiry never redeliver custody or fall back to another primary."
		}
		if profile == usernameSigninProfile {
			definition["description"] = "Explicit username/password-first TOTP selection retains the exact original username-signin flow, browser/device custody and remember choice. Current username and credential/factor authority are native. Correct password commits either an authoritative known-empty-factor session or a challenge-only X-MFA-Token. No session or synchronizer accompanies the challenge. Ambiguity, replay, cancellation, errors and expiry never redeliver custody or fall back to another primary."
		}
	}
	if requireCaptcha {
		definition["description"] = definition["description"].(string) + " Explicit CAPTCHA selection requires the original provider response and invokes only the same configured native signin owner's CAPTCHA port, with no ordinary signin fallback."
	}
	if trustedDevice {
		definition["description"] = definition["description"].(string) + " This profile also accepts the optional remembered-device cookie after original password verification. Known device completion returns a password-assurance session and, only when due, one successor with the original expiry. The device command has no password recovery projection. Absence preserves TOTP; attempted device denial, failure, or ambiguity never reveals a challenge or credentials."
		definition["security"] = append(definition["security"].([]any), map[string]any{"PasswordSigninOriginalFlow": []string{}, "PasswordSigninBrowserDevice": []string{}, "PasswordSigninTrustedDevice": []string{}})
		cookies := responses["200"].(map[string]any)["headers"].(map[string]any)["Set-Cookie"].(map[string]any)
		cookies["description"] = cookies["description"].(string) + " A due rotation delivers one separate Secure/HttpOnly/Lax/host-only remembered-device cookie without extending its original expiry. Keep each Set-Cookie field separate."
	}
	if localized {
		attempt["properties"].(map[string]any)["message"] = text(8192)
		definition["parameters"] = append(definition["parameters"].([]any), map[string]any{
			"name": "Accept-Language", "in": "header", "schema": text(signinMaximumLanguageBytes),
			"description": "Advisory preference for password-signin error text. Invalid, oversized or repeated fields use the configured default.",
		})
		for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
			reply := responses[status].(map[string]any)
			headers, _ := reply["headers"].(map[string]any)
			if headers == nil {
				headers = make(map[string]any)
				reply["headers"] = headers
			}
			headers["Content-Language"] = map[string]any{"description": "Language of the optional public error message.", "schema": text(128)}
			headers["Vary"] = map[string]any{"description": "Includes Accept-Language for localized JSON attempts.", "schema": map[string]any{"type": "string"}}
		}
	}
	if c.RequiredPasswordChange {
		definition["description"] = definition["description"].(string) + " Explicit required-password-change selection additionally admits the distinct native change-only child after real password comparison and configured policy. Only X-Password-Change-Token carries its original browser-bound capability; no session, synchronizer or MFA proof accompanies it. The original password.change owner consumes it and clears exactly its pending generation. Ordinary/MFA authority remains native and unchanged for users without a pending generation."
	}
	data, _ := json.Marshal(definition)
	wire := &identityhttp.WireOperation{Definition: data}
	for _, item := range []struct{ name, cookie, description string }{{prefix + "SigninOriginalFlow", "__Host-identity_flow", "Original pre-auth browser possession, not a user session."}, {prefix + "SigninBrowserDevice", "__Host-identity_device", "Original signed correlation, never account/MFA/hardware authority or replacement issuance."}} {
		scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": item.cookie, "description": item.description})
		wire.SecuritySchemes = append(wire.SecuritySchemes, identityhttp.WireComponent{Name: item.name, Definition: scheme})
	}
	if trustedDevice {
		scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": trustedDeviceSigninCookie, "description": "Optional remembered device, usable only after valid original password authentication. Never log or send it in JSON."})
		wire.SecuritySchemes = append(wire.SecuritySchemes, identityhttp.WireComponent{Name: "PasswordSigninTrustedDevice", Definition: scheme})
	}
	return wire
}
