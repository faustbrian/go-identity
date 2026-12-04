package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func auditExportWire(cookie string) *identityhttp.WireOperation {
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	jsonContent := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	request := object([]string{"investigationId", "queryDigest", "format", "maximumRecords", "maximumBytes", "reason"}, map[string]any{
		"investigationId": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]{1,128}$", "description": "Exact case-sensitive retained investigation identifier; not authority."},
		"queryDigest":     map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "description": "Nonzero immutable search/list query digest in exact lowercase hexadecimal."},
		"format":          map[string]any{"type": "string", "enum": []string{"jsonl", "csv"}},
		"maximumRecords":  map[string]any{"type": "integer", "minimum": 1, "maximum": auditExportMaximumRecords, "description": "Exact positive base-10 integer; no fraction, exponent or quoted number."},
		"maximumBytes":    map[string]any{"type": "integer", "minimum": 1, "maximum": auditExportMaximumBytes, "description": "Authorized byte ceiling, not a request to truncate records. Exact positive base-10 integer."},
		"reason":          map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "pattern": "^[a-z0-9._-]{1,512}$", "writeOnly": true, "description": "Native-registered machine-readable export reason; never returned."},
		"cursor":          map[string]any{"type": "string", "maxLength": 1024, "pattern": "^[!-~]{0,1024}$", "writeOnly": true, "description": "Optional opaque continuation bound to the exact export intent; omission or empty starts at the beginning."},
	})
	responseHeader := func(schema any) map[string]any { return map[string]any{"required": true, "schema": schema} }
	responseHeaders := map[string]any{
		"Content-Length":        responseHeader(map[string]any{"type": "string", "pattern": "^(0|[1-9][0-9]{0,7})$", "description": "Exact stream length, at least zero and no greater than requested maximumBytes or 67108864. Zero is permitted only for JSONL with SHA-256 of empty bytes; CSV always includes its header and is nonempty."}),
		"Content-Digest":        responseHeader(map[string]any{"type": "string", "pattern": "^sha-256=:[A-Za-z0-9+/]{43}=:$", "description": "SHA-256 of exact raw export bytes in standard padded base64."}),
		"Content-Disposition":   responseHeader(map[string]any{"type": "string", "enum": []string{`attachment; filename="audit-export.jsonl"`, `attachment; filename="audit-export.csv"`}}),
		"X-Audit-ID":            responseHeader(map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]{1,128}$", "description": "Original immutable protected export access record."}),
		"X-Continuation-Cursor": map[string]any{"schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "pattern": "^[!-~]{1,1024}$"}, "description": "Present only when the declared bound stops this traversal. Not authority."},
	}
	success := map[string]any{"description": "Exact bounded redacted export after acknowledged protected audit and durable output. Raw bytes without JSON framing. Content-Type and fixed attachment filename follow requested format. Transfer failure is observable through Content-Length; no error document is appended.", "headers": responseHeaders, "content": map[string]any{
		"application/x-ndjson": map[string]any{"schema": map[string]any{"type": "string", "format": "binary", "minLength": 0, "maxLength": auditExportMaximumBytes}},
		"text/csv":             map[string]any{"schema": map[string]any{"type": "string", "format": "binary", "minLength": 1, "maxLength": auditExportMaximumBytes}},
	}}
	failure := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "unavailable", "rate_limited", "misdirected_request", "not_found", "method_not_allowed"}}})
	responses := map[string]any{"200": success}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted failure without export, content metadata, audit ID, cursor, secret input, diagnostics or cookie mutation. Unknown outcomes never disclose success. No automatic replay.", "content": jsonContent(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": responseHeader(map[string]any{"type": "string", "const": "POST"})}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": responseHeader(map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$", "description": "Shared audited rate.admin hint of 1..60 whole seconds; never authority for automatic replay."})}
	header := func(name string, schema any, description string) map[string]any {
		return map[string]any{"in": "header", "name": name, "required": true, "schema": schema, "description": description}
	}
	const schemeName = "AuditExportCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": auditExportOperation,
		"description": "Explicit opt-in exact POST on the mapped HTTPS tenant. Only the original ordinary fresh audit-exporter cookie, exact trusted Origin and stored-session synchronizer supply custody. No Referer fallback, independent CSRF token age, alternate credentials, query, trailers or caller tenant/actor overrides. Current authentication, investigation authorization and registered reason precede shared audited rate.admin admission with the native-derived actor. Event and field grants are enforced before disclosure, including on exact retries. No new credential, cookie or raw audit payload disclosure. Responses are no-store and nosniff.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters": []any{
			header("Origin", text(1, 2048), "Exactly one explicit trusted HTTPS origin matching the mapped request origin. No Referer fallback."),
			header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}, "Exactly one canonical original stored-session synchronizer token; body and cookies never substitute."),
			header("Idempotency-Key", map[string]any{"type": "string", "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}, "Exactly one opaque case-sensitive request key preserved without trimming. Query, JSON, cookies and aliases never substitute."),
		},
		"requestBody": map[string]any{"required": true, "content": jsonContent(request)}, "responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Required singleton original ordinary audit-exporter session cookie; no impersonation, account-set credential or Authorization fallback."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
