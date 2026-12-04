package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func auditGetWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	identifier := map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]{1,128}$"}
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
	record := object([]string{"recordID", "tenantID", "eventType", "occurredAt", "fields"}, map[string]any{
		"recordID": identifier, "tenantID": identifier,
		"eventType":  map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[a-z0-9._-]{1,128}$"},
		"occurredAt": map[string]any{"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z$", "description": "Nonzero recorded UTC instant in years 1..9999."},
		"fields":     map[string]any{"type": "array", "minItems": 2, "maxItems": 2, "prefixItems": []any{actor, subject}, "items": false},
	})
	success := object([]string{"record"}, map[string]any{"record": record})
	failure := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "misdirected_request", "rate_limited", "unavailable", "not_found", "method_not_allowed"}}})
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	responses := map[string]any{"200": map[string]any{"description": "One exact tenant-bound permission-filtered projection, never a raw record. Fields are actor.id then subject.id; redacted values are empty. No cookies are changed.", "content": content(success)}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted failure without a partial record, credentials, payloads, backend diagnostics or cookie mutation.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": "GET"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$"}, "description": "Shared audited rate.admin delay of 1..60 whole seconds; never automatic replay authority."}}
	const schemeName = "AuditGetCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": auditGetOperation,
		"description": "Explicit opt-in exact GET on the mapped HTTPS tenant, with only the original ordinary session cookie. Exactly one opaque recordID query parameter is required and preserved unchanged. Native fresh authentication and exact audit policy precede one synchronous shared audited rate.admin admission with the native-derived actor. No body, trailer, alternate credentials, CSRF inputs, idempotency keys or caller tenant/actor overrides. Central CORS remains in force. Responses are no-store, nosniff and credential-free, with no automatic retry.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters":  []any{map[string]any{"in": "query", "name": "recordID", "required": true, "schema": identifier, "description": "Case-sensitive opaque audit locator; no authority or payload permission."}},
		"responses":   responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Required singleton original ordinary session cookie. No Authorization, impersonation or account-set credential fallback."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
