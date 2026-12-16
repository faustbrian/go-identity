package oauthserverhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func clientDeleteWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	input := object([]string{"clientID", "version"}, map[string]any{
		"clientID": map[string]any{"type": "string", "pattern": `^managed\.[A-Za-z0-9_-]{22}$`},
		"version":  map[string]any{"type": "integer", "minimum": 1, "maximum": uint64(18446744073709551614)},
	})
	success := object([]string{"deleted", "completion"}, map[string]any{
		"deleted": map[string]any{"type": "boolean", "const": true},
		"completion": object([]string{"outcome", "commandID", "replayed"}, map[string]any{
			"outcome":   map[string]any{"type": "string", "const": "committed"},
			"commandID": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_-]{22}$`},
			"replayed":  map[string]any{"type": "boolean"},
		}),
	})
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response("Committed withdrawal, including an authenticated original keyed replay. No client metadata or secret is returned.", success)}
	for status, codes := range map[string][]string{
		"400": {"invalid_request"}, "403": {"authorization_denied", "https_required"}, "404": {"not_found"}, "405": {"method_not_allowed"},
		"409": {"conflict", "in_progress"}, "421": {"misdirected_request"}, "429": {"temporarily_unavailable"},
		"503": {"temporarily_unavailable", "unavailable", "unknown_completion"},
	} {
		responses[status] = response("Redacted denial, not an acknowledged withdrawal.", object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": codes}}))
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": `^[0-9]+$`}}}
	parameters := []any{}
	for _, header := range []struct {
		name   string
		schema any
	}{
		{"Origin", text(1, 2048)}, {"X-CSRF-Token", map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_-]{43}$`}}, {"Idempotency-Key", text(1, 256)},
	} {
		parameters = append(parameters, map[string]any{"name": header.name, "in": "header", "required": true, "schema": header.schema})
	}
	definition, _ := json.Marshal(map[string]any{
		"operationId": clientDeleteOperation, "responses": responses, "parameters": parameters,
		"description": "Explicit withdrawal of one exact managed client/version. Owner and tenant are deployment configuration, never request inputs. Requires exact issuer HTTPS Origin, original cookie and synchronizer, fresh ordinary password primary, native current management permission and the original Idempotency-Key on every retry. Recovery and durable withdrawal remain native-owned. No registration edits or secret custody are selected. Every response is non-cacheable.",
		"security":    []any{map[string]any{"OAuthClientDeleteSession": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": input}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "OAuthClientDeleteSession", Definition: scheme}}}
}
