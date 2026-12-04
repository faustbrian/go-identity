package sessionhttp

import (
	"encoding/json"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func auditListWire(cookie string) *identityhttp.WireOperation {
	const cursorPattern = "^[A-Za-z0-9._-]*$"
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	identifier := map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]{1,128}$"}
	// AuditListResult reuses AuditGetRecord; keep its closed field grants and
	// durable identifier bounds aligned with audit_get_wire.go.
	field := object([]string{"name", "value", "redacted"}, map[string]any{
		"name":     map[string]any{"type": "string", "enum": []string{"actor.id", "subject.id"}},
		"value":    map[string]any{"type": "string", "maxLength": auditGetFieldValueBytes, "pattern": "^[^\\x00]*$", "description": "Durable audit identifier: at most 1024 UTF-8 bytes, without NUL."},
		"redacted": map[string]any{"type": "boolean"},
	})
	field["if"] = map[string]any{"properties": map[string]any{"redacted": map[string]any{"const": true}}}
	field["then"] = map[string]any{"properties": map[string]any{"value": map[string]any{"const": ""}}}
	actor, subject := map[string]any{}, map[string]any{}
	for key, value := range field {
		actor[key], subject[key] = value, value
	}
	actor["allOf"] = []any{map[string]any{"properties": map[string]any{"name": map[string]any{"const": "actor.id"}}}}
	subject["allOf"] = []any{map[string]any{"properties": map[string]any{"name": map[string]any{"const": "subject.id"}}}}
	instant := map[string]any{"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z$", "description": "Nonzero UTC instant in years 1..9999, with at most nine fractional digits."}
	record := object([]string{"recordID", "tenantID", "eventType", "occurredAt", "fields"}, map[string]any{
		"recordID": identifier, "tenantID": identifier,
		"eventType":  map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[a-z0-9._-]{1,128}$"},
		"occurredAt": instant,
		"fields":     map[string]any{"type": "array", "minItems": 2, "maxItems": 2, "prefixItems": []any{actor, subject}, "items": false},
	})
	cursor := map[string]any{"type": "string", "maxLength": 1024, "pattern": cursorPattern, "description": "Opaque native URL-safe recorded-time cursor; empty at completion and never authentication or authorization."}
	records := map[string]any{"type": "array", "maxItems": 500, "items": record}
	success := map[string]any{"oneOf": []any{
		object([]string{"records", "nextCursor"}, map[string]any{
			"records": records, "nextCursor": cursor,
		}),
		object([]string{"records", "nextCursor", "investigationId", "queryDigest"}, map[string]any{
			"records": records, "nextCursor": cursor, "investigationId": identifier,
			"queryDigest": map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "not": map[string]any{"const": strings.Repeat("0", 64)}},
		}),
	}, "description": "Native retention returns investigationId and its exact immutable queryDigest together. Ordinary lists omit both. Neither identifier nor digest conveys authority."}
	failure := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "misdirected_request", "rate_limited", "unavailable", "not_found", "method_not_allowed"}}})
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	responses := map[string]any{"200": map[string]any{"description": "Bounded permission-filtered records in native recorded-time order, with at most the requested limit and no duplicate record IDs. OccurredAt neither establishes that order nor the requested range. Fields are actor.id then subject.id; redacted values are empty. No cookies are changed.", "content": content(success)}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted failure without partial records, cursors, credentials, payloads, backend diagnostics or cookie mutation.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": "GET"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$"}, "description": "Shared audited rate.admin delay of 1..60 whole seconds, never automatic replay authority."}}
	const schemeName = "AuditListCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": auditListOperation,
		"description": "Explicit opt-in exact GET on the mapped HTTPS tenant with only the original ordinary session cookie. Exactly singleton from, to and limit are required; cursor is optional. The inclusive UTC recorded-time range spans at most 31 days; limit is canonical decimal 1..500. An optional cursor has 1..1024 URL-safe bytes and is passed unchanged to native scope validation. Native fresh authentication and exact list policy precede one synchronous shared audited rate.admin admission with the native-derived actor. No body, trailer, alternate credentials, CSRF inputs, idempotency keys or caller tenant/actor overrides. Central CORS remains in force. Responses are no-store, nosniff and credential-free, bounded to 8 MiB including JSON escaping, with no automatic retry.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters": []any{
			map[string]any{"in": "query", "name": "from", "required": true, "schema": instant, "description": "Inclusive UTC recorded-time lower bound, no later than to."},
			map[string]any{"in": "query", "name": "to", "required": true, "schema": instant, "description": "Inclusive UTC recorded-time upper bound, at most 31 days after from."},
			map[string]any{"in": "query", "name": "limit", "required": true, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 500}, "description": "Canonical decimal without sign, leading zero, exponent or fraction."},
			map[string]any{"in": "query", "name": "cursor", "required": false, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "pattern": cursorPattern}, "description": "Optional nonempty opaque native recorded-time locator. No normalization, padding or authority."},
		},
		"responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Required singleton original ordinary session cookie. No Authorization, impersonation or account-set credential fallback."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
