package mfahttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func securityKeyAssertOptionsWire(c SecurityKeyAssertOptionsConfig) *identityhttp.WireOperation {
	text := func(lo, hi int) any { return map[string]any{"type": "string", "minLength": lo, "maxLength": hi} }
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	outcome := map[string]any{"type": "string", "enum": []string{"none", "committed", "not_committed", "unknown", "conflict", "in_progress"}}
	success := object([]string{"commitOutcome", "commandID", "replayed"}, map[string]any{"commitOutcome": map[string]any{"const": "committed"}, "commandID": text(22, 22), "expiresAt": map[string]any{"type": "string", "format": "date-time"}, "replayed": map[string]any{"type": "boolean", "description": "True for a retry with the same Idempotency-Key; a replay never carries options. A client that lost them requests new options with a new Idempotency-Key, which spends another continuation attempt."}, "options": map[string]any{"type": "object", "description": "WebAuthn PublicKeyCredentialRequestOptions JSON for the account's confirmed security key. commandID is the ceremony the assertion completes. Only the invocation that freshly committed the command."}})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{"commitOutcome": outcome, "commandID": text(22, 22), "replayed": map[string]any{"type": "boolean"}, "error": map[string]any{"type": "string", "enum": []string{"unavailable", "invalid_request", "not_found", "method_not_allowed", "misdirected_request", "origin_or_csrf_denied", "denied", "rate_limited", "conflict", "in_progress", "unknown", "not_committed", "options_unavailable"}}})
	response := func(schema any) any {
		return map[string]any{"description": "No-store original outcome. No session is issued.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"202", "400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	responses["409"].(map[string]any)["description"] = "conflict: the Idempotency-Key was used with another request. options_unavailable: the command committed (an attempt was spent) but its options cannot be delivered; request new options with a new Idempotency-Key."
	responses["202"].(map[string]any)["description"] = "The outcome is not known yet; repeat the same request with the same Idempotency-Key."
	for _, status := range []string{"202", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	}
	parameters := []any{}
	for _, p := range []struct {
		name   string
		schema any
	}{{"Origin", map[string]any{"type": "string", "enum": []identityhttp.Origin{c.Origin}}}, {"Idempotency-Key", text(1, 256)}} {
		parameters = append(parameters, map[string]any{"name": p.name, "in": "header", "required": true, "schema": p.schema})
	}
	body := object([]string{"preAuthID", "continuationID", "token", "callbackURL"}, map[string]any{"preAuthID": text(22, 22), "continuationID": text(22, 22), "token": text(32, 4096), "callbackURL": map[string]any{"type": "string", "enum": []string{c.CallbackURL}}})
	definition, _ := json.Marshal(map[string]any{"operationId": securityKeyAssertOptionsOperation, "description": "Security-key assertion options for an original password-MFA continuation that allows security-key. The original flow and device cookies, exact HTTPS Origin and continuation token are required; the account's one confirmed security key is selected natively. Each fresh options command spends one continuation attempt; the last attempt is kept for completion. A retry with the same Idempotency-Key returns metadata. No session, factor change, Authorization or CSRF header, redirect, query or trailers.", "security": []any{map[string]any{"MFAOriginalFlow": []string{}, "MFABrowserDevice": []string{}}}, "parameters": parameters, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": body}}}, "responses": responses})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: mfaBrowserSchemes()}
}
