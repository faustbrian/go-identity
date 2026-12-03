package sessionhttp

import (
	"encoding/json"
	"net/http"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func durableLastMethodWire(route durableMethodRoute, cookie string) *identityhttp.WireOperation {
	schemeName := strings.ReplaceAll(route.id, ".", "_") + "_OriginalCookie"
	object := func(properties map[string]any, required ...string) map[string]any {
		schema := map[string]any{"type": "object", "additionalProperties": false, "properties": properties}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	parameter := func(name, in string, required bool, schema any) any {
		return map[string]any{"name": name, "in": in, "required": required, "schema": schema}
	}
	method := map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[a-z0-9][a-z0-9._:-]*$"}
	commandID := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	outcomes := map[string]any{"type": "string", "enum": []string{"committed", "not_committed", "unknown", "conflict", "in_progress"}}
	failureFields := map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "unauthenticated", "denied", "origin_denied", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "conflict", "in_progress"}}}
	success := object(map[string]any{"consented": map[string]any{"type": "boolean"}, "observed": map[string]any{"type": "boolean"}, "method": method, "matches": map[string]any{"type": "boolean"}}, "consented", "observed")
	description := "Read the current authenticated self's durable consent and advisory login-method state. Optional method compares actual observations only, never a display default. Neither state nor match authenticates anything. No cookies or synchronizers are emitted."
	definition := map[string]any{"operationId": route.id, "security": []any{map[string]any{schemeName: []string{}}}, "parameters": []any{parameter("method", "query", false, method)}}
	if route.method == http.MethodPost {
		description = "Change only the current authenticated self's selected durable last-login preference. Requires the original primary cookie, exact mapped HTTPS Origin, current stored synchronizer, one original Idempotency-Key and JSON {}. Retries report original command history, not current consent or authentication; they cannot restore withdrawn consent or renew the session. No cookie, session or synchronizer output."
		definition["parameters"] = []any{
			parameter("Origin", "header", true, map[string]any{"type": "string", "minLength": 1, "maxLength": 2048}),
			parameter("X-CSRF-Token", "header", true, map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}),
			parameter("Idempotency-Key", "header", true, map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]+$"}),
		}
		definition["requestBody"] = map[string]any{"required": true, "content": content(object(map[string]any{}))}
		success = object(map[string]any{"commandID": commandID, "commitOutcome": map[string]any{"type": "string", "const": "committed"}}, "commandID", "commitOutcome")
		failureFields["commandID"], failureFields["commitOutcome"] = commandID, outcomes
	}
	responses := map[string]any{"200": map[string]any{"description": "No-store advisory result or original command outcome; never current authentication authority.", "content": content(success)}}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "No-store finite redacted denial or unavailable original outcome.", "content": content(object(failureFields, "error"))}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	for _, status := range []string{"409", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "integer", "minimum": 1}}}
	}
	definition["description"], definition["responses"] = description, responses
	body, _ := json.Marshal(definition)
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "The current primary original cookie, never a last-method hint or bearer."})
	return &identityhttp.WireOperation{Definition: body, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
