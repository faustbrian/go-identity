package mfahttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func securityKeyVerifyWire(c SecurityKeyVerifyConfig) *identityhttp.WireOperation {
	text := func(lo, hi int) any { return map[string]any{"type": "string", "minLength": lo, "maxLength": hi} }
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	outcome := map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}}
	success := object([]string{"commitOutcome", "commandID", "factorID", "activated", "replayed"}, map[string]any{"commitOutcome": map[string]any{"const": "committed"}, "commandID": text(22, 22), "factorID": text(1, 128), "activated": map[string]any{"type": "boolean", "description": "True only for the invocation that freshly committed the confirmation."}, "replayed": map[string]any{"type": "boolean"}})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{"commitOutcome": outcome, "commandID": text(22, 22), "error": map[string]any{"type": "string", "enum": []string{"unavailable", "invalid_request", "not_found", "method_not_allowed", "misdirected_request", "origin_or_csrf_denied", "denied", "rate_limited", "conflict", "in_progress", "unknown", "not_committed"}}})
	response := func(schema any) any {
		return map[string]any{"description": "No-store original outcome. No session is issued.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"202", "400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	responses["409"].(map[string]any)["description"] = "conflict: this commandID already committed another request. It is also the answer to a retry after the confirmed security key was removed (an administrative reset or a disable): the original outcome can no longer be matched, so start again with new options."
	responses["202"].(map[string]any)["description"] = "The outcome is not known yet (in progress or unknown); repeat the same request with the same commandID."
	for _, status := range []string{"202", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	parameters := []any{}
	for _, p := range []struct {
		name   string
		schema any
	}{{"Origin", map[string]any{"type": "string", "enum": []identityhttp.Origin{c.Origin}}}, {"X-CSRF-Token", text(43, 43)}} {
		parameters = append(parameters, map[string]any{"name": p.name, "in": "header", "required": true, "schema": p.schema})
	}
	body := object([]string{"commandID", "ceremonyID", "response"}, map[string]any{"commandID": text(22, 22), "ceremonyID": text(22, 22), "response": map[string]any{"type": "object", "description": "WebAuthn PublicKeyCredential registration JSON, at most 128 KiB."}})
	definition, _ := json.Marshal(map[string]any{"operationId": securityKeyVerifyOperation, "description": "Cookie-only security-key second-factor registration verify for an issued options ceremony. commandID is the client's own verify command: repeat it unchanged to recover the outcome; a changed request under it is a conflict. Exact HTTPS Origin and native stored-session synchronizer required; the options command's session must still be current. Confirms the account's first active factor and issues no session. 202 means repeat the same request; 503 not_committed means start again. No Idempotency-Key, Authorization fallback, subject selection, redirect, query or trailers.", "security": []any{map[string]any{"MFAEnrollmentSession": []string{}}}, "parameters": parameters, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}}, "responses": responses})
	cookie, _ := c.Cookie.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "Original authenticated primary session; never an enrollment-generated session."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "MFAEnrollmentSession", Definition: scheme}}}
}
