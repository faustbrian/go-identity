package passwordhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewRequiredPasswordChangeFeature selects the change-only alternative of the
// existing password.change route. It cannot coexist with self-change at that
// route. Combine its descriptor with sibling password operations under one owner.
// No native authority is supplied by route metadata or feature construction.
func NewRequiredPasswordChangeFeature(c RequiredPasswordChangeConfig) (identityhttp.Feature, error) {
	h, err := NewRequiredPasswordChangeHandler(c)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{Owner: "identity/password", OperationID: "identity.password.change", Handler: h, CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFBoundOrigin, RefererFallback: identityhttp.RefererFallbackDeny}, MaximumSerializedBytes: 4096})
	if err != nil {
		return identityhttp.Feature{}, err
	}
	op.Wire = requiredPasswordChangeWire()
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/password", Operations: []identityhttp.OperationDescriptor{op}})
}

func requiredPasswordChangeWire() *identityhttp.WireOperation {
	text := func(max int) any { return map[string]any{"type": "string", "minLength": 1, "maxLength": max} }
	object := func(required []string, properties map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	success := object([]string{"changed", "commandID", "commitOutcome", "credentialVersion", "authorityInvalidated"}, map[string]any{"changed": map[string]any{"const": true}, "commandID": text(22), "commitOutcome": map[string]any{"const": "committed"}, "credentialVersion": map[string]any{"type": "integer", "minimum": 2}, "authorityInvalidated": map[string]any{"const": true}})
	failure := object([]string{"changed", "commitOutcome", "error"}, map[string]any{"changed": map[string]any{"const": false}, "commandID": text(22), "commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}, "error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "not_found", "method_not_allowed", "misdirected_request", "https_required", "origin_denied", "conflict", "in_progress", "rate_limited", "rate_limiter_unavailable", "unavailable"}}})
	response := func(schema any) any {
		return map[string]any{"description": "No-store/nosniff original command metadata; never credentials, automatic retry or proof of rollback.", "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response(success)}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = response(failure)
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[1-9][0-9]{0,3}$"}}}
	definition, _ := json.Marshal(map[string]any{"operationId": "identity.password.change", "description": "Explicit browser-bound required-password-change profile. The original one-use capability and original preauth cookie retain exact pending password generation and bound Origin. No session/MFA/reset proof, target or generation override is accepted. Native admission, policy, counters and password screening remain mandatory in the original Work. Exact key retries return only the original receipt; completion issues no session or synchronizer. Obtain a fresh ordinary signin only after successful change.", "security": []any{map[string]any{"RequiredPasswordChangeProof": []string{}, "RequiredPasswordChangeBrowser": []string{}}}, "parameters": []any{map[string]any{"in": "header", "name": "Idempotency-Key", "required": true, "schema": text(256)}, map[string]any{"in": "header", "name": "Origin", "required": true, "schema": text(2048)}}, "requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object([]string{"newPassword"}, map[string]any{"newPassword": map[string]any{"type": "string", "minLength": 1, "maxLength": 1 << 20, "writeOnly": true}})}}}, "responses": responses})
	proof, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "header", "name": "X-Password-Change-Token", "description": "Exactly one original reveal-once browser-bound change-only capability. Never log or put in a URL."})
	browser, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": "__Host-identity_flow", "description": "Original preauth browser possession; never an ordinary session."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "RequiredPasswordChangeProof", Definition: proof}, {Name: "RequiredPasswordChangeBrowser", Definition: browser}}}
}
