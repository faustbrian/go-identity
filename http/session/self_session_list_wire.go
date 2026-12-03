package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func selfSessionListWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	cursor := map[string]any{"type": "string", "minLength": 46, "maxLength": 215, "pattern": "^[A-Za-z0-9_-]+$",
		"description": "Native v1 scope-bound keyset locator; not authorization. Reuse the same inactive filter."}
	instant := map[string]any{"type": "string", "format": "date-time"}
	device := object([]string{"sessionID", "label", "lastSeenAt", "expiresAt", "current", "inactive"}, map[string]any{
		"sessionID": map[string]any{"type": "string", "pattern": "^[!-~]{1,128}$"},
		"label": map[string]any{"type": "string", "maxLength": 128, "pattern": "^[^\\u0000-\\u001f\\u007f-\\u009f]*$",
			"description": "Untrusted display text, at most 128 UTF-8 bytes, without control runes. It confers no device trust."},
		"lastSeenAt": instant, "expiresAt": instant,
		"current": map[string]any{"type": "boolean"}, "inactive": map[string]any{"type": "boolean"},
	})
	page := object([]string{"sessions"}, map[string]any{
		"sessions": map[string]any{"type": "array", "maxItems": 100, "items": device}, "nextCursor": cursor,
	})
	failure := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{
		"invalid_request", "unauthenticated", "denied", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable",
	}}})
	responses := map[string]any{"200": map[string]any{
		"description": "Bounded own-session page. An empty page can still have a next cursor when records were filtered. No cookies are issued or changed.", "content": content(page),
	}}
	for _, status := range []string{"400", "401", "403", "404", "405", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted denial with no session page or cookie mutation.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": "GET"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "integer", "minimum": 1}}}
	const schemeName = "SelfSessionListOriginalCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": selfSessionListOperation,
		"description": "List only the authenticated original's own sessions on the mapped HTTPS tenant. No user or tenant override, alternate credential, body, CSRF input, or idempotency key.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters": []any{
			map[string]any{"name": "limit", "in": "query", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}, "description": "Canonical decimal without sign or leading zero."},
			map[string]any{"name": "cursor", "in": "query", "schema": cursor},
			map[string]any{"name": "includeInactive", "in": "query", "schema": map[string]any{"type": "boolean", "default": false}, "description": "If present, exactly true or false."},
		},
		"responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
