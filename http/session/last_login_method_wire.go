package sessionhttp

import (
	"encoding/json"
	"net/http"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func lastMethodWire(route lastMethodRoute, sessionCookie string) *identityhttp.WireOperation {
	text := func(max int) any { return map[string]any{"type": "string", "minLength": 1, "maxLength": max} }
	object := func(properties map[string]any, required ...string) map[string]any {
		schema := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
		if len(required) > 0 {
			schema["required"] = required
		}
		return schema
	}
	respond := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	definition := map[string]any{"operationId": route.id, "security": []any{}}
	wire := &identityhttp.WireOperation{}
	description := "Read the display hint from the selected Secure host-only cookie on the mapped HTTPS origin. Unavailable hints are omitted, including before signin. This read does not authenticate, renew the hint, or issue any cookie."
	success := respond("No-store advisory result.", object(map[string]any{"method": text(64)}))
	statuses := []string{"400", "404", "405", "421", "429", "503"}
	if route.id == lastMethodCheck {
		description = "Compare the scoped display hint to exactly one candidate method. Unavailable or different hints return false; no authentication is performed."
		definition["parameters"] = []any{map[string]any{"in": "query", "name": "method", "required": true, "schema": text(64)}}
		success = respond("No-store advisory match.", object(map[string]any{"matches": map[string]any{"type": "boolean"}}, "matches"))
	}
	if route.method == http.MethodPost {
		description = "Clear only the host-local display hint. The active primary session cookie, exact Origin and its stored synchronizer are required. No session or server-side state is deleted. A valid repeat is successful; no bearer or replay key is accepted."
		statuses = append(statuses, "403")
		definition["security"] = []any{map[string]any{"LastMethodCurrentSession": []string{}}}
		scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": sessionCookie, "description": "The original active primary session cookie, not the display hint."})
		wire.SecuritySchemes = []identityhttp.WireComponent{{Name: "LastMethodCurrentSession", Definition: scheme}}
		definition["parameters"] = []any{
			map[string]any{"in": "header", "name": "Origin", "required": true, "schema": text(2048)},
			map[string]any{"in": "header", "name": "X-CSRF-Token", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
		}
		definition["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": object(map[string]any{})}}}
		success = respond("No-store hint-only deletion.", object(map[string]any{"cleared": map[string]any{"const": true}}, "cleared"))
		success["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Exact secure host-only display cookie deletion, no session credentials.", "schema": text(512)}}
	}
	responses := map[string]any{"200": success}
	for _, status := range statuses {
		responses[status] = respond("No-store redacted rejection.", object(map[string]any{"error": text(128)}, "error"))
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	definition["responses"], definition["description"] = responses, description
	wire.Definition, _ = json.Marshal(definition)
	return wire
}
