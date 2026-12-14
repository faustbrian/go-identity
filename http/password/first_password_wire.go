package passwordhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// This private wire projection selects the original Email OTP source, never a
// reflected native request, generic proof dispatcher or new canonical endpoint.
func firstPasswordWire(c FirstPasswordConfig) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	command := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "not": map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"}}
	codes := map[string]any{"type": "string", "enum": []string{"invalid_request", "not_found", "method_not_allowed", "misdirected_request", "https_required", "origin_denied", "denied", "rate_limited", "unavailable", "conflict", "in_progress"}}
	success := object([]string{"set", "commandID", "commitOutcome", "credentialVersion"}, map[string]any{"set": map[string]any{"const": true}, "commandID": command, "commitOutcome": map[string]any{"const": "committed"}, "credentialVersion": map[string]any{"const": 1}})
	attempt := object([]string{"set", "commitOutcome", "error"}, map[string]any{"set": map[string]any{"const": false}, "commandID": command, "commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}, "error": codes})
	attempt["allOf"] = []any{map[string]any{"if": map[string]any{"properties": map[string]any{"commitOutcome": map[string]any{"enum": []string{"not_committed", "committed", "unknown", "in_progress"}}}}, "then": map[string]any{"required": []string{"commandID"}}}}
	failure := map[string]any{"oneOf": []any{object([]string{"error"}, map[string]any{"error": codes}), attempt}}
	response := func(schema any) map[string]any {
		return map[string]any{"description": "No-store/nosniff. Original secret-free command observations; no cookie, bearer, CSRF, password, code or recovery authorization.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	for _, status := range []string{"409", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Known bounded whole seconds. Preserve original key/input; ambiguity never authorizes a replacement command.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	plain := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = plain
	responses["408"] = map[string]any{"description": "Canceled during shared origin admission; no native first-password execution.", "content": map[string]any{"text/plain": plain}}
	request := object([]string{"sendCommandID", "code", "newPassword"}, map[string]any{"sendCommandID": command, "code": map[string]any{"type": "string", "pattern": "^[!-~]{4,128}$", "writeOnly": true}, "newPassword": map[string]any{"type": "string", "minLength": 1, "maxLength": min(c.Network.Limits.MaximumDecodedBytes, uint64(1<<20)), "writeOnly": true}})
	definition := map[string]any{
		"operationId": "identity.password.set",
		"description": "Selected original Email OTP bearer-only first-password profile, not reset/admin/OAuth or generic proof dispatch. Exactly sendCommandID, code and newPassword in closed bounded JSON. Trusted primary bearer observation supplies the unchanged original session, tenant and user; no body/cookie identity or caller override. Exactly one required header supplies the byte-preserved native request key. Native ownership independently authorizes current source/action, enforces HIBP and password policy, and consumes the original committed protected-action OTP atomically with version-one credential creation. No automatic retry, session revocation/rotation, bearer delivery or fallback. Error-free known commit alone reports set=true; committed errors and ambiguity remain original historical observations. Password/code bytes are not normalized and raw/decoded byte budgets remain enforced.",
		"security":    []any{map[string]any{"FirstPasswordEmailOTPBearer": []string{}}},
		"parameters":  []any{map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "description": "Exactly one original opaque key; body/query/form/cookie/trailer alternatives deny.", "schema": map[string]any{"type": "string", "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}},
		"responses":   responses,
	}
	data, _ := json.Marshal(definition)
	scheme, _ := json.Marshal(map[string]any{"type": "http", "scheme": "bearer", "description": "Exactly one strict Authorization: Bearer original native Email OTP session. Ambient cookies ignored; no cookie or CSRF fallback."})
	return &identityhttp.WireOperation{Definition: data, SecuritySchemes: []identityhttp.WireComponent{{Name: "FirstPasswordEmailOTPBearer", Definition: scheme}}}
}
