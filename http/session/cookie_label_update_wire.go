package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func cookieLabelUpdateWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	parameter := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	id := map[string]any{"type": "string", "pattern": "^[!-~]{1,128}$"}
	commandID := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	version := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)}
	expected := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0) - 1}
	label := map[string]any{"type": "string", "maxLength": 128, "pattern": "^[^\\u0000-\\u001f\\u007f-\\u009f]*$",
		"description": "At most 128 UTF-8 bytes. Omission or an empty string clears the label; this text conveys no trust."}
	proof := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}
	request := object([]string{"sessionID", "expectedVersion"}, map[string]any{"sessionID": id, "expectedVersion": expected, "deviceLabel": label})
	device := object([]string{"sessionID", "label", "lastSeenAt", "expiresAt", "current", "inactive"}, map[string]any{
		"sessionID": id, "label": label, "lastSeenAt": map[string]any{"type": "string", "format": "date-time"},
		"expiresAt": map[string]any{"type": "string", "format": "date-time"}, "current": map[string]any{"type": "boolean", "const": true},
		"inactive": map[string]any{"type": "boolean", "const": false},
	})
	committed := map[string]any{"type": "string", "const": "committed"}
	fresh := object([]string{"commandID", "commitOutcome", "session", "device"}, map[string]any{"commandID": commandID, "commitOutcome": committed,
		"session": object([]string{"id", "version"}, map[string]any{"id": id, "version": version}), "device": device})
	history := object([]string{"commandID", "commitOutcome"}, map[string]any{"commandID": commandID, "commitOutcome": committed})
	failure := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string"}, "commandID": commandID,
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"committed", "not_committed", "unknown", "conflict", "in_progress"}}})
	responses := map[string]any{"200": map[string]any{
		"description": "A fresh commit returns the exact new version, safe display metadata and replacement proof. A keyed retry discloses only the original outcome; neither changes the original cookie.",
		"content":     content(map[string]any{"oneOf": []any{fresh, history}}),
		"headers": map[string]any{
			"X-CSRF-Token":      map[string]any{"schema": proof, "description": "Only on a freshly acknowledged commit before the original admission expires."},
			"X-Session-Version": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[1-9][0-9]{0,19}$"}, "description": "Only on a fresh commit."},
		},
	}}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted denial, original outcome, or dependency failure; never a replacement proof.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	for _, status := range []string{"409", "429"} {
		responses[status].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "integer", "minimum": 1}}}
	}
	const schemeName = "CookieLabelUpdateOriginalCookie"
	definition, _ := json.Marshal(map[string]any{"operationId": cookieLabelUpdateOperation,
		"description": "Change only the active original session's device label. For a retry, present the current proof and the same original command input and key. Never reuse a retired proof.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters": []any{
			parameter("Origin", map[string]any{"type": "string", "maxLength": 2048}), parameter("X-CSRF-Token", proof),
			parameter("Idempotency-Key", map[string]any{"type": "string", "minLength": 16, "maxLength": 128}),
		},
		"requestBody": map[string]any{"required": true, "content": content(request)}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
