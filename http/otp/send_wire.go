package otphttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func emailSigninSendWireSelected(localized bool, captcha ...bool) *identityhttp.WireOperation {
	text := func(max int) any { return map[string]any{"type": "string", "minLength": 1, "maxLength": max} }
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	errorCode := map[string]any{"type": "string", "enum": sendPublicErrorCodes}
	success := object([]string{"accepted", "commandID", "commitOutcome"}, map[string]any{"accepted": map[string]any{"const": true}, "commandID": id, "commitOutcome": map[string]any{"const": "committed"}})
	failedAttempt := object([]string{"accepted", "commitOutcome", "error"}, map[string]any{"accepted": map[string]any{"const": false}, "commandID": id, "commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}, "error": errorCode})
	failure := map[string]any{"oneOf": []any{object([]string{"error"}, map[string]any{"error": errorCode}), failedAttempt}}
	response := func(schema any) any {
		return map[string]any{"description": "Enumeration-safe original command status, no-store/nosniff. Acceptance is not recipient existence, challenge state or delivery. No cookies, credentials or response trailers.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"202": response(success)}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	responses["409"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Bounded whole seconds when available; preserve original key and input for native replay resolution, never replace ambiguous commands.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	responses["403"].(map[string]any)["description"] = "Origin denial, or a definite refusal with commitOutcome not_committed: a hook rejection (rejected) or the risk policy's denial (denied). Nothing was sent. A risk denial is final for its Idempotency-Key: a same-key retry returns it again. No-store/nosniff; no cookies, credentials or response trailers."
	responses["429"].(map[string]any)["description"] = "A definite refusal with commitOutcome not_committed: delivery admission, the send family's resend interval or hourly send limit, or the risk policy's throttle. Nothing was sent. A send-family or risk refusal is final for its Idempotency-Key: a same-key retry returns it again, even after Retry-After has passed. Send again after Retry-After with a new Idempotency-Key. No-store/nosniff; no cookies, credentials or response trailers."
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Whole seconds, 1 to 3600, before a send with a new Idempotency-Key can be accepted; 1 once the wait has passed.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	plain := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = plain
	responses["408"] = map[string]any{"description": "Canceled during shared origin admission; no native Send.", "content": map[string]any{"text/plain": plain}}
	definition := map[string]any{"operationId": "identity.otp.send", "description": "Selected email/signin profile only. Exact HTTPS mapped tenant and initiating Origin, original flowID/cookie and existing scoped browser-device cookie are mandatory; no fallback issuance. Email-owned bounded normalization precedes shared delivery admission and one native Send. Trusted actor/policy/target, IP and device are never body choices; purpose/channel are fixed. Header-only exact idempotency; no query, trailers, Authorization or automatic retry. Native service owns primary custody, counted risk and durable issuance or indistinguishable suppression.", "security": []any{map[string]any{"IdentityOTPOriginalFlow": []any{}, "IdentityOTPBrowserDevice": []any{}}}, "parameters": []any{map[string]any{"name": "Origin", "in": "header", "required": true, "schema": text(2048)}, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object([]string{"flowID", "email"}, map[string]any{"flowID": id, "email": map[string]any{"type": "string", "minLength": 3, "maxLength": 4096, "writeOnly": true, "description": "Bounded UTF-8 exact mailbox under configured owning email policy; raw and canonical byte bounds are enforced at runtime."}})}}}, "responses": responses}
	if len(captcha) == 1 && captcha[0] {
		errorCode["enum"] = append(errorCode["enum"].([]string), "captcha_rejected")
		schema := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
		schema["required"] = append(schema["required"].([]string), "captchaToken")
		schema["properties"].(map[string]any)["captchaToken"] = map[string]any{"type": "string", "minLength": 1, "maxLength": 8192, "writeOnly": true, "description": "Opaque provider response, verified once by the native owner for the original command; never echoed or retained."}
	}
	if localized {
		failedAttempt["properties"].(map[string]any)["message"] = text(8192)
		definition["parameters"] = append(definition["parameters"].([]any), map[string]any{
			"name": "Accept-Language", "in": "header", "schema": text(signinMaximumLanguageBytes),
			"description": "Advisory preference for email-signin Send public error text. Invalid, oversized or repeated fields use the configured default.",
		})
		for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
			reply := responses[status].(map[string]any)
			headers, _ := reply["headers"].(map[string]any)
			if headers == nil {
				headers = make(map[string]any)
				reply["headers"] = headers
			}
			headers["Content-Language"] = map[string]any{"description": "Language of the optional public JSON error message, not shared-router plaintext denial.", "schema": text(128)}
			headers["Vary"] = map[string]any{"description": "Includes Accept-Language for localized JSON attempts only.", "schema": map[string]any{"type": "string"}}
		}
	}
	data, _ := json.Marshal(definition)
	device, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-identity_device", "description": "Original scoped non-authenticating browser correlation; never session authority or MFA trust. Missing/invalid/expired custody denies, never mints a replacement."})
	flow := signinWire().SecuritySchemes[0]
	return &identityhttp.WireOperation{Definition: data, SecuritySchemes: []identityhttp.WireComponent{flow, {Name: "IdentityOTPBrowserDevice", Definition: device}}}
}
