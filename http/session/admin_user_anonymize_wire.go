package sessionhttp

import (
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

func adminUserAnonymizeWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "description": "Canonical nonzero 128-bit identifier."}
	version := map[string]any{"type": "string", "pattern": "^[1-9][0-9]{0,19}$", "description": "Canonical positive decimal uint64 string in 1..18446744073709551615, without sign or leading zeros. Historical committed value, not current authority."}
	request := object([]string{"userID", "reason"}, map[string]any{
		"userID":   text(128),
		"reason":   map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "writeOnly": true, "description": "Native-allowlisted UTF-8 reason code, at most 512 bytes, without whitespace or controls. Never returned."},
		"password": map[string]any{"type": "string", "minLength": 1, "maxLength": 1048576, "writeOnly": true, "description": "Optional ephemeral password, at most 1048576 bytes and within the configured decoded-body bound. Presence requires the original signed __Host-identity_device cookie. Native policy owns initial password obligation; keyed retries may omit password and device. Never returned or retained by HTTP."},
	})
	success := object([]string{"commandID", "commitOutcome", "status", "cascadeID", "generation", "userVersion", "legalHold", "legalHoldVersion", "retentionPolicyVersion"}, map[string]any{
		"commandID": id, "commitOutcome": map[string]any{"const": "committed"}, "status": map[string]any{"const": "pending"}, "cascadeID": id,
		"generation": map[string]any{"type": "string", "const": "1"}, "userVersion": version, "legalHold": map[string]any{"type": "boolean"},
		"legalHoldVersion": version, "retentionPolicyVersion": version,
	})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{
		"commandID":     id,
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "unknown", "conflict", "in_progress"}},
		"error":         map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "unavailable", "rate_limited", "misdirected_request", "not_found", "method_not_allowed"}},
	})
	responses := map[string]any{"200": map[string]any{
		"description": "Original committed pending anonymization admission, including exact keyed recovery. Legal hold and retention versions are historical receipt data, not permission to erase held data. No terminal cleanup, cookie or CSRF issuance is asserted.", "content": content(success),
	}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted non-success without password, proof, target, audit or pending-admission projection. Validated bound noncommitted native results retain original command correlation, including a matching typed native failure; errors and unknown outcomes never become success. No automatic replay or cookie mutation.", "content": content(failure)}
	}
	// The shared router and method dispatcher can reject before the leaf's
	// command envelope exists. Only their exact error-only variants are added.
	for status, code := range map[string]string{
		"400": "invalid_request", "403": "https_required", "404": "not_found", "405": "method_not_allowed", "421": "misdirected_request", "503": "unavailable",
	} {
		early := object([]string{"error"}, map[string]any{"error": map[string]any{"const": code}})
		responses[status].(map[string]any)["content"] = content(map[string]any{"oneOf": []any{failure, early}})
	}
	// Shared CORS can reject or observe cancellation before leaf dispatch.
	originContent := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = originContent
	responses["408"] = map[string]any{"description": "Cancellation during shared origin admission; no command or cookie delivery.", "content": map[string]any{"text/plain": originContent}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{
		"description": "Shared audited rate.admin delay of 1..60 whole seconds; never authority for automatic replay.", "schema": map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$"},
	}}
	header := func(name string, schema any, description string) map[string]any {
		return map[string]any{"in": "header", "name": name, "required": true, "schema": schema, "description": description}
	}
	const schemeName = "AdminUserAnonymizeCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": identity.UserAnonymizeOperation,
		"description": "Explicit opt-in exact POST on the mapped HTTPS tenant. Only the original ordinary administrator cookie and current stored-session synchronizer supply custody. Explicit trusted Origin must match the exact mapped origin, without Referer fallback. Authorization, alternate credentials, query, trailers and unknown fields deny. Native fresh authentication and exact authority derive the actor before one synchronous shared audited rate.admin admission and keyed intent. Native policy alone supplies password obligation, retention, legal hold and proof authority. Network comes only from resolved canonical ClientIP, never JSON. Password presence additionally requires original signed __Host-identity_device correlation resolved against the exact mapped tenant/origin and clock; only DeviceID reaches native work, not the cookie. Passwordless keyed retries do not require a device. No device is issued or renewed. Responses are no-store and nosniff, with no automatic retry or cookie mutation.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters": []any{
			header("Origin", text(2048), "Exactly one explicit trusted HTTPS Origin matching the mapped request origin. No Referer fallback."),
			header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}, "Exactly one canonical original stored-session synchronizer; cookies and JSON never supply CSRF authority."),
			header("Idempotency-Key", map[string]any{"type": "string", "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}, "Exactly one opaque case-sensitive request key preserved without trimming. No body, query or cookie alternatives or response disclosure."),
			map[string]any{"in": "cookie", "name": "__Host-identity_device", "required": false, "content": map[string]any{"text/plain": map[string]any{"schema": map[string]any{"type": "string", "minLength": 114, "maxLength": 114, "pattern": "^[A-Za-z0-9_-]{114}$"}}}, "description": "Conditionally required exactly once when password is present. Original signed non-authenticating browser correlation bound to this mapped tenant/origin and current clock; never raw client device input, issuance or renewal. Not required or resolved for passwordless keyed retries."},
		},
		"requestBody": map[string]any{"required": true, "content": content(request)}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Required singleton original ordinary administrator session cookie; no impersonation, account-set or Authorization fallback."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
