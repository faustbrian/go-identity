package apikeyhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func deleteExpiredWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	cursor := map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "pattern": "^[A-Za-z0-9_-]{1,512}$", "description": "Opaque native live-keyset position retaining the original cutoff; grants no authority."}
	inputCursor := map[string]any{"type": "string", "minLength": 0, "maxLength": 512, "pattern": "^[A-Za-z0-9_-]{0,512}$", "description": "Opaque native live-keyset position; omitted or empty starts a sweep. A continuation retains the original cutoff and grants no authority."}
	success := object([]string{"deleted"}, map[string]any{
		"deleted":    map[string]any{"type": "integer", "minimum": 0, "maximum": 500, "description": "Original confirmed committed tombstone count, at most the requested limit. Zero is valid."},
		"nextCursor": cursor,
	})
	failure := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "forbidden", "misdirected_request", "rate_limited", "unavailable", "conflict", "not_found", "method_not_allowed", "retry_horizon_expired"}}})
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	responses := map[string]any{"200": map[string]any{"description": "Confirmed native committed page, including exact keyed replay; zero deleted is valid. nextCursor is omitted at the end of the scan. No cookies or credentials are returned.", "content": content(success)}}
	for _, status := range []string{"400", "403", "404", "405", "409", "410", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted non-success without count, cursor, cookie mutation or credential disclosure. Unknown native outcome never becomes success; no automatic replay is authorized.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$"}, "description": "Audited shared administrative quota delay in 1..60 whole seconds, not permission for automatic replay."}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": deleteExpiredOperation,
		"description": "Explicit cookie-only administrator cleanup on the mapped HTTPS tenant. Exactly one trusted Origin must equal the mapped request origin with no Referer fallback. The original ordinary session cookie and stored-session X-CSRF-Token supply custody; Authorization and impersonation child substitution deny. The native owner derives the current administrator before one synchronous shared rate.admin admission. Strict bounded JSON accepts limit and optional cursor/correlationID only; query, trailers, owner, actor, tenant, IP, credential and body idempotency overrides deny. Exactly one original Idempotency-Key is required and retained for exact native replay. Continuation retains the native cutoff and each page needs current authority. No automatic retry or independent CSRF freshness policy is introduced. Responses are no-store and nosniff and never alter cookies.",
		"security":    []any{map[string]any{"APIKeyDeleteExpiredCookie": []string{}}},
		"parameters": []any{
			map[string]any{"in": "header", "name": "Origin", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 2048}, "description": "Singleton exact trusted HTTPS Origin matching the mapped request origin; no Referer fallback."},
			map[string]any{"in": "header", "name": "X-CSRF-Token", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}, "description": "Singleton original stored-session synchronizer; no cookie, form or JSON fallback."},
			map[string]any{"in": "header", "name": "Idempotency-Key", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}, "description": "One original opaque key, preserved without normalization. Reuse only with the exact original page intent."},
		},
		"requestBody": map[string]any{"required": true, "content": content(object([]string{"limit"}, map[string]any{
			"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "description": "Mandatory native bound on processed records, not only changed records."},
			"cursor":        inputCursor,
			"correlationID": map[string]any{"type": "string", "minLength": 0, "maxLength": 128, "pattern": "^[!-~]{0,128}$", "description": "Safe correlation only; omitted or empty uses the native default. Grants no command or continuation authority."},
		}))},
		"responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Required singleton original ordinary administrator session cookie. No bearer or impersonation child substitute."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "APIKeyDeleteExpiredCookie", Definition: scheme}}}
}
