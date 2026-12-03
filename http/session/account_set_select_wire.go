package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func accountSetSelectionWire() *identityhttp.WireOperation {
	identifier := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	synchronizer := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}
	version := map[string]any{"type": "integer", "minimum": 0, "maximum": ^uint64(0)}
	sessionID := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	content := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}}}
	}
	parameter := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	params := []any{
		parameter("Origin", map[string]any{"type": "string", "maxLength": 2048, "description": "Exact selected HTTPS origin. Deployment trust values are not exported."}),
		parameter("Idempotency-Key", map[string]any{"type": "string", "minLength": accountSetRequestKeyMin, "maxLength": accountSetRequestKeyMax}),
		parameter(accountSetCallerSlotHeader, map[string]any{"type": "string", "pattern": "^[1-8]$", "description": "Original caller slot, unchanged on retry after the selection has moved."}),
		parameter("X-CSRF-Token", synchronizer), parameter(accountSetTargetCSRFHeader, synchronizer),
	}
	request := content([]string{"containerID", "targetSessionID", "expectedSetVersion"}, map[string]any{"containerID": identifier, "targetSessionID": sessionID, "expectedSetVersion": version})
	result := map[string]any{
		"commitOutcome": map[string]any{"const": "committed"}, "commandID": identifier, "sessionID": sessionID,
		"setVersion": version, "cookieSlot": map[string]any{"type": "integer", "minimum": 1, "maximum": 8},
	}
	responses := map[string]any{"200": map[string]any{"description": "Committed selection and original cookie slot. Retry returns only the original command outcome and ID.", "content": content([]string{"commitOutcome", "commandID"}, result)}}
	failure := content([]string{"commitOutcome", "error"}, map[string]any{
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}},
		"commandID":     identifier, "error": map[string]any{"type": "string"},
	})
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted outcome without session or cookie delivery.", "content": failure}
	}
	originFailure := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"] = map[string]any{"application/json": failure["application/json"], "text/plain": originFailure}
	responses["408"] = map[string]any{"description": "Cancellation during shared origin admission.", "content": map[string]any{"text/plain": originFailure}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	const schemeName = "SessionAccountSetContainerCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": accountSetSelectOperation, "description": "Select an already retained account. Requires the container cookie and original cookies in the caller and target slots, with their separate synchronizers. No session issuance, cookie replacement, or fallback.",
		"parameters": params, "security": []any{map[string]any{schemeName: []string{}}},
		"requestBody": map[string]any{"required": true, "content": request}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": accountSetBrowserCookieName})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
