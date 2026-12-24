package mfahttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func securityKeyOptionsWire(c SecurityKeyOptionsConfig) *identityhttp.WireOperation {
	text := func(lo, hi int) any { return map[string]any{"type": "string", "minLength": lo, "maxLength": hi} }
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	outcome := map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}}
	success := object([]string{"commitOutcome", "commandID", "factorID", "expiresAt", "replayed"}, map[string]any{"commitOutcome": map[string]any{"const": "committed"}, "commandID": text(1, 128), "factorID": text(1, 128), "expiresAt": map[string]any{"type": "string", "format": "date-time"}, "replayed": map[string]any{"type": "boolean", "description": "True for a retry with the same Idempotency-Key. A replay never carries options: they go only to the invocation that freshly committed the command. A client that lost them starts again with a new Idempotency-Key and a new password verification; the pending key expires at expiresAt."}, "options": map[string]any{"type": "object", "description": "WebAuthn PublicKeyCredentialCreationOptions JSON. Only the invocation that freshly committed the command; absent on retry."}})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{"commitOutcome": outcome, "commandID": text(1, 128), "factorID": text(1, 128), "expiresAt": map[string]any{"type": "string", "format": "date-time"}, "replayed": map[string]any{"type": "boolean"}, "error": map[string]any{"type": "string", "enum": []string{"unavailable", "invalid_request", "not_found", "method_not_allowed", "misdirected_request", "origin_or_csrf_denied", "denied", "rate_limited", "conflict", "in_progress", "unknown", "not_committed", "options_unavailable"}}})
	response := func(schema any) any {
		return map[string]any{"description": "No-store original outcome. No session is issued and no factor is active.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"202", "400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	responses["409"].(map[string]any)["description"] = "conflict: the Idempotency-Key was used with another request. options_unavailable: the command committed (commitOutcome committed, with commandID, factorID and expiresAt) but its options cannot be delivered; start again with a new Idempotency-Key and a new password verification. The stranded pending key expires at expiresAt. No session is issued and no factor is active."
	for _, status := range []string{"202", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	parameters := []any{}
	for _, p := range []struct {
		name   string
		schema any
	}{{"Origin", map[string]any{"type": "string", "enum": []identityhttp.Origin{c.Origin}}}, {"X-CSRF-Token", text(43, 43)}, {"Idempotency-Key", text(1, 256)}} {
		parameters = append(parameters, map[string]any{"name": p.name, "in": "header", "required": true, "schema": p.schema})
	}
	definition, _ := json.Marshal(map[string]any{"operationId": securityKeyOptionsOperation, "description": "Cookie-only security-key second-factor registration options using the original primary session and a committed action-specific password verification. Exact HTTPS Origin and native stored-session synchronizer required. Creates a pending security key; an account holds at most one and must have no active factor. The request key is unchanged on retry, and a retry returns metadata without options. 202 means repeat the same key; 503 not_committed means start again with a new key; 409 options_unavailable means the command committed without deliverable options: start again with a new Idempotency-Key and a new password verification. No Authorization fallback, subject selection, redirect, query or trailers.", "security": []any{map[string]any{"MFAEnrollmentSession": []string{}}}, "parameters": parameters, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object([]string{"proofID"}, map[string]any{"proofID": text(22, 128)})}}}, "responses": responses})
	cookie, _ := c.Cookie.DeletionAttributes()
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name, "description": "Original authenticated primary session; never an enrollment-generated session."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "MFAEnrollmentSession", Definition: scheme}}}
}
