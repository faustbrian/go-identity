package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func localePreferenceWire(cookie string, mutation bool) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	locale := map[string]any{"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$", "description": "Exact canonical supported BCP 47 locale. Native policy owns canonicalization and supported-catalog membership; transport never normalizes or persists a fallback."}
	positiveVersion := map[string]any{"type": "string", "minLength": 1, "maxLength": 20, "pattern": "^[1-9][0-9]{0,19}$", "description": "Canonical positive base-10 uint64 string, at most 18446744073709551615. No leading zero, sign, whitespace, fraction or exponent."}
	success := object([]string{"locale", "noticeVersion", "version"}, map[string]any{"locale": locale, "noticeVersion": positiveVersion, "version": positiveVersion})
	failure := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "preference_absent", "conflict", "unavailable", "outcome_unknown", "rate_limited", "misdirected_request", "not_found", "method_not_allowed"}}})
	responses := map[string]any{"200": map[string]any{"description": "Only the authoritative persisted preference; no fallback, tenant, subject, credential, cookie or synchronizer projection.", "content": content(success)}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted no-store failure. Authoritative absence, no-write conflict, unavailable operation and uncertain mutation remain distinct. An unknown outcome requires exactly the unchanged original command; no automatic retry.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	method, operation, schemeName := "GET", localePreferenceGetOperation, "LocalePreferenceGetCookie"
	if mutation {
		method, operation, schemeName = "PUT", localePreferenceSetOperation, "LocalePreferenceSetCookie"
	}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": method}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Native shared operation-rate delay, never automatic retry authority.", "schema": map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$"}}}
	definition := map[string]any{
		"operationId": operation,
		"description": "Separately selected original ordinary-session preference operation on the exact mapped HTTPS tenant. The selected native owner authenticates its original-session profile, derives the exact subject from current primary authority, and owns authorization and shared operation rate. No tenant or subject input, alternate credentials, query, trailers, fallback persistence, cookie mutation or implicit registration. Responses are no-store and nosniff.",
		"security":    []any{map[string]any{schemeName: []string{}}}, "responses": responses,
	}
	if mutation {
		header := func(name string, schema any, description string) map[string]any {
			return map[string]any{"in": "header", "name": name, "required": true, "schema": schema, "description": description}
		}
		definition["parameters"] = []any{
			header("Origin", map[string]any{"type": "string", "minLength": 1, "maxLength": 2048}, "Exactly one configured HTTPS Origin matching the mapped request origin. No Referer fallback."),
			header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}, "Original stored-session synchronizer; native owns current cryptographic validation and lifetime. No independent transport age policy."),
			header("Idempotency-Key", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "minLength": 22, "maxLength": 22}, "Exactly the canonical nonzero 128-bit native CommandID in unpadded base64url. Preserve original bytes and all command fields across retries. The all-zero identifier is invalid."),
		}
		definition["requestBody"] = map[string]any{"required": true, "description": "At most 1024 bytes, duplicate/unknown fields denied. No normalization or caller authority fields.", "content": content(object([]string{"locale", "noticeVersion", "expectedVersion"}, map[string]any{
			"locale": locale, "noticeVersion": positiveVersion,
			"expectedVersion": map[string]any{"type": "string", "minLength": 1, "maxLength": 20, "pattern": "^(0|[1-9][0-9]{0,19})$", "description": "Canonical uint64 decimal string at most 18446744073709551614, leaving room for exactly one committed successor. Zero means create only."},
		}))}
	} else {
		definition["description"] = definition["description"].(string) + " GET rejects body, CSRF and idempotency inputs before native work; a missing saved preference returns preference_absent, never an inferred locale. Central CORS owns browser read-origin policy."
	}
	raw, _ := json.Marshal(definition)
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Singleton original ordinary-session cookie for the selected native authentication profile. No impersonation, account-set credential or Authorization fallback."})
	return &identityhttp.WireOperation{Definition: raw, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
