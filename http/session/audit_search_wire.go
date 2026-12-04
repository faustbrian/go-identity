package sessionhttp

import (
	"encoding/json"
	"strings"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func auditSearchWire(cookie string) *identityhttp.WireOperation {
	const cursorPattern = "^[A-Za-z0-9._-]*$"
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	fieldName := map[string]any{"type": "string", "enum": []string{"actor.id", "subject.id", "resource.id"}}
	eventType := map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[a-z0-9._-]{1,128}$"}
	id := map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]{1,128}$"}
	predicateID := map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "pattern": "^[^\\x00-\\x1f\\x7f-\\x9f]+$", "description": "Exact case-sensitive identifier with at most 512 UTF-8 bytes and no control characters."}
	instant := map[string]any{"type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z$"}
	field := object([]string{"name", "value", "redacted"}, map[string]any{
		"name": fieldName, "value": map[string]any{"type": "string", "maxLength": auditGetFieldValueBytes, "pattern": "^[^\\x00]*$"},
		"redacted": map[string]any{"type": "boolean"},
	})
	field["if"] = map[string]any{"properties": map[string]any{"redacted": map[string]any{"const": true}}}
	field["then"] = map[string]any{"properties": map[string]any{"value": map[string]any{"const": ""}}}
	field["else"] = map[string]any{"properties": map[string]any{"value": map[string]any{"minLength": 1}}}
	record := object([]string{"recordID", "tenantID", "eventType", "occurredAt", "fields"}, map[string]any{
		"recordID": id, "tenantID": id, "eventType": eventType, "occurredAt": instant,
		"fields": map[string]any{"type": "array", "minItems": 1, "maxItems": 3, "items": field},
	})
	success := object([]string{"records", "nextCursor", "queryDigest"}, map[string]any{
		"records":         map[string]any{"type": "array", "maxItems": 500, "items": record},
		"nextCursor":      map[string]any{"type": "string", "maxLength": 1024, "pattern": cursorPattern},
		"queryDigest":     map[string]any{"type": "string", "pattern": "^[0-9a-f]{64}$", "not": map[string]any{"const": strings.Repeat("0", 64)}},
		"investigationId": id,
	})
	failure := object([]string{"error"}, map[string]any{"error": map[string]any{
		"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "misdirected_request", "rate_limited", "unavailable", "not_found", "method_not_allowed"},
	}})
	responses := map[string]any{"200": map[string]any{
		"description": "Bounded permission-filtered projections in native recording order, no duplicate record IDs. Fields follow the request order and redacted values are empty. The keyed intent digest is lowercase hex. An optional investigationId identifies native retention of that exact query digest and conveys no authority. No cookies are changed.",
		"content":     content(success),
	}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted failure without partial records, cursors, digests, credentials or backend diagnostics.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{
		"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"},
	}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": "GET"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{
		"schema": map[string]any{"type": "string", "pattern": "^([1-9]|[1-5][0-9]|60)$"},
	}}
	param := func(name string, required bool, schema any, description string) map[string]any {
		return map[string]any{"in": "query", "name": name, "required": required, "schema": schema, "description": description}
	}
	arrayParam := func(name string, required bool, maximum int, items any, description string) map[string]any {
		return map[string]any{
			"in": "query", "name": name, "required": required, "description": description,
			"content": content(map[string]any{"type": "array", "minItems": 1, "maxItems": maximum, "uniqueItems": true, "items": items}),
		}
	}
	const schemeName = "AuditSearchCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": auditSearchOperation,
		"description": "Opt-in GET for a mapped HTTPS tenant and the original ordinary session cookie. Query parameters are exact singleton values; encode each array as one percent-encoded JSON value within the selected URI budget. Supply at least one predicate family. The UTC recording-time range is at most 31 days. Native authorization of every exact filter precedes one shared audited administrative admission and lookup. No body, trailer, alternate credentials, CSRF inputs, idempotency keys or caller tenant/actor overrides. Central CORS applies. Responses are no-store, nosniff and bounded to 12 MiB.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters": []any{
			param("from", true, instant, "Inclusive UTC recording-time lower bound."),
			param("to", true, instant, "Inclusive UTC recording-time upper bound."),
			param("limit", true, map[string]any{"type": "integer", "minimum": 1, "maximum": 500}, "Canonical decimal."),
			param("cursor", false, map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "pattern": cursorPattern}, "Opaque search continuation; never read authority."),
			arrayParam("eventTypes", false, 64, eventType, "Exact registered event classes."),
			arrayParam("actorIDs", false, 64, predicateID, "Exact audited actor identifiers."),
			arrayParam("subjectIDs", false, 64, predicateID, "Exact canonical user subjects."),
			arrayParam("resourceIDs", false, 64, predicateID, "Exact canonical resource targets."),
			arrayParam("fields", true, 3, fieldName, "Ordered projection, independently permission-filtered."),
		},
		"responses": responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Original ordinary session cookie; no alternate credential fallback."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
