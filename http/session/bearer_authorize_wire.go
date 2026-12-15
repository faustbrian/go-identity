package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func bearerAuthorizeWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	parameter := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	text := func(max int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": max}
	}
	success := content(object([]string{"continuation", "expires_at", "issue_path"}, map[string]any{
		"continuation": map[string]any{"type": "string", "minLength": 32, "maxLength": 4096, "pattern": "^[!-~]{32,4096}$"},
		"expires_at":   map[string]any{"type": "string", "format": "date-time"},
		"issue_path":   map[string]any{"const": bearerIssuePath},
	}))
	failure := content(object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{
		"invalid_request", "origin_denied", "issuance_denied", "not_found", "method_not_allowed", "misdirected_request", "https_required", "rate_limited", "unavailable", "outcome_unknown",
	}}}))
	responses := map[string]any{"200": map[string]any{"description": "Exact newly committed native authorization. Reveal-once continuation only, never a session bearer. No cookies or state renewal; Cache-Control: no-store.", "content": success}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted no-store denial without continuation, bearer or cookies. Replay cannot recover secret output. Unknown requires native reconciliation by the original command, never an HTTP retry.", "content": failure}
	}
	originFailure := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"] = map[string]any{"application/json": failure["application/json"], "text/plain": originFailure}
	responses["408"] = map[string]any{"description": "Canceled during shared origin admission, without credentials.", "content": map[string]any{"text/plain": originFailure}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[1-9][0-9]*$"}}}
	const schemeName = "SessionBearerAuthorizeSourceCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": bearerAuthorizeOperation,
		"description": "Authorize one bounded bearer-issuance continuation with the selected original browser cookie and stored session synchronizer at the exact trusted HTTPS initiating Origin. Native authentication, freshness, non-impersonation, session:bearer-issue permission and original keyed commit are mandatory. Exactly the configured audience, target origin and transport are admitted. No bearer/pre-auth/cached fallback, request command selector, query/form/trailer alternatives, cookie change or authority renewal. Every response is no-store.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters": []any{
			parameter("Origin", map[string]any{"type": "string", "maxLength": 2048, "description": "Exactly the selected canonical HTTPS initiating origin. No Referer fallback; deployment trust values are not exported."}),
			parameter("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$", "description": "Original stored session synchronizer, verified by the native owner. No independent maximum-age lease."}),
			parameter("Idempotency-Key", map[string]any{"type": "string", "minLength": 16, "maxLength": 128, "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{16,128}$", "description": "Original exact case-sensitive client retry key. Never a command ID or response field; no trimming, normalization or alternate channel."}),
		},
		"requestBody": map[string]any{"required": true, "content": content(object([]string{"sessionID", "sessionVersion", "audience", "origin", "lifetimeSeconds", "transport"}, map[string]any{
			"sessionID": text(128), "sessionVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": uint64(^uint64(0))},
			"audience": text(256), "origin": text(2048), "lifetimeSeconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 900},
			"transport": map[string]any{"type": "string", "enum": []string{"body", "response-header"}},
		}))},
		"responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Only the selected original browser cookie. Authorization is forbidden; no alternate source can authenticate."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
