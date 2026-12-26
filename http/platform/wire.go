package platformhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const platformScheme = "PlatformAdminCookie"

func object(required []string, properties map[string]any) map[string]any {
	return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
}

func statementSchema() map[string]any {
	value := object([]string{"kind"}, map[string]any{
		"kind":   map[string]any{"type": "string", "enum": []string{"null", "string", "bool", "int", "float", "time", "ip", "string_set"}},
		"string": map[string]any{"type": "string", "description": "String, RFC 3339 time or IP address operand."},
		"bool":   map[string]any{"type": "boolean"},
		"number": map[string]any{"type": "string", "description": "An int is its canonical base-10 integer. A float is the ECMAScript Number-to-String form of RFC 8785 (JCS): the shortest round-tripping digits, plain decimal for magnitudes from 1e-6 below 1e21, otherwise exponent form such as 1e+21 or 1.5e-7; negative zero is refused."},
		"set":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Present only for string_set: sorted, duplicate-free; [] for the empty set."},
	})
	condition := object([]string{"attribute", "operator", "value"}, map[string]any{
		"attribute": map[string]any{"type": "string", "minLength": 1},
		"operator":  map[string]any{"type": "string", "enum": []string{"equal", "not_equal", "contains", "less", "greater"}},
		"value":     value,
	})
	return object([]string{"resource_type", "action", "conditions"}, map[string]any{
		"resource_type": map[string]any{"type": "string", "minLength": 1},
		"resource_id":   map[string]any{"type": "string", "description": "Omit for a type-level statement."},
		"action":        map[string]any{"type": "string", "minLength": 1},
		"conditions":    map[string]any{"type": "array", "maxItems": 64, "items": condition, "description": "Sorted by attribute, operator and value; empty for none."},
	})
}

// routeWire describes one closed platform route: headers, body, results and
// the closed error codes.
func routeWire(cookie session.CookiePolicy, rt route, includeScheme bool) (*identityhttp.WireOperation, error) {
	attributes, err := cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	version := map[string]any{"type": "integer", "minimum": 1}
	ids := map[string]any{"type": "array", "maxItems": 256, "uniqueItems": true, "items": text}
	properties := map[string]any{
		"statement":           statementSchema(),
		"statement_id":        text,
		"expected_version":    version,
		"detach_from_roles":   map[string]any{"type": "boolean"},
		"role_id":             text,
		"name":                text,
		"statement_ids":       map[string]any{"type": "array", "maxItems": 256, "items": text, "description": "Statement IDs in any order; the server stores them sorted bytewise. A repeated ID is refused with error invalid_request and field statement_ids. The Idempotency-Key fingerprint covers the sorted set, so a retry with the same key and the IDs in another order replays the original result."},
		"replacement_role_id": map[string]any{"type": "string", "maxLength": 128, "description": "Empty removes the role from its holders."},
	}
	body := map[string]any{}
	for _, field := range rt.fields {
		body[field] = properties[field]
	}
	statement := statementSchema()
	statement["required"] = append([]string{"statement_id", "version"}, statement["required"].([]string)...)
	statement["properties"].(map[string]any)["statement_id"] = text
	statement["properties"].(map[string]any)["version"] = version
	var result map[string]any
	switch rt.operation {
	case statementCreateOperation, statementUpdateOperation:
		result = object([]string{"statement", "policy_version"}, map[string]any{"statement": statement, "affected_roles": ids, "policy_version": version})
	case roleCreateOperation, roleUpdateOperation:
		result = object([]string{"role", "policy_version"}, map[string]any{
			"role":           object([]string{"role_id", "name", "statement_ids", "version"}, map[string]any{"role_id": text, "name": text, "statement_ids": ids, "version": version}),
			"impact":         object([]string{"added_statement_ids", "removed_statement_ids", "assignments", "assignments_truncated"}, map[string]any{"added_statement_ids": ids, "removed_statement_ids": ids, "assignments": map[string]any{"type": "integer", "minimum": 0, "maximum": 1000}, "assignments_truncated": map[string]any{"type": "boolean"}}),
			"policy_version": version,
		})
	default:
		result = deletionSchema()
	}
	errorBody := object([]string{"error"}, map[string]any{
		"error":    map[string]any{"type": "string", "enum": []string{"invalid_request", "forbidden", "not_found", "method_not_allowed", "conflict", "catalog_moved", "actor_moved", "misdirected_request", "rate_limited", "configuration_error", "unavailable"}},
		"progress": deletionSchema(),
		"field":    map[string]any{"type": "string", "description": "The request member at fault, when known, such as statement_ids for a repeated statement ID."},
	})
	unknown := object([]string{"commit_outcome", "command_id"}, map[string]any{"commit_outcome": map[string]any{"const": "unknown"}, "command_id": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$"}})
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	responses := map[string]any{
		"200": map[string]any{"description": "The committed result.", "content": content(result)},
		"202": map[string]any{"description": unknownDescription(rt.keyed), "content": content(unknown)},
	}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Closed bounded no-store error; a stopped delete step carries its progress.", "content": content(errorBody)}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Bounded ceiling seconds for a known rate rejection.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	parameters := []any{map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}}}
	keyRule := "No Idempotency-Key is accepted: repeat the same request until the phase is deleted."
	if rt.keyed {
		parameters = append(parameters, map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "writeOnly": true}})
		keyRule = "Exactly one Idempotency-Key is required; a same-key retry returns the original outcome."
	}
	definition := map[string]any{
		"operationId": rt.operation,
		"security":    []any{map[string]any{platformScheme: []string{}}},
		"parameters":  parameters,
		"requestBody": map[string]any{"required": true, "content": content(object(rt.fields, body))},
		"responses":   responses,
		"description": "The current original control-plane administrator cookie session, with a fresh password session and a TOTP confirmation within the deployment's bound (at most fifteen minutes), changes the platform authority catalog on the control-plane tenant's HTTPS host only. Exact Origin and the stored session CSRF synchronizer are required; Authorization headers and query strings are refused. " + keyRule + " Canonical rate.admin applies before the native owner, which rechecks the session inside its protected Work, decides the action at the catalog's current policy version and fences the catalog and item versions.",
	}
	wire, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	out := &identityhttp.WireOperation{Definition: wire}
	if includeScheme {
		scheme, err := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": attributes.Name, "description": "Exact configured secure original session cookie. No Authorization or fallback credential."})
		if err != nil {
			return nil, identityhttp.ErrInvalidInput
		}
		out.SecuritySchemes = []identityhttp.WireComponent{{Name: platformScheme, Definition: scheme}}
	}
	return out, nil
}

func deletionSchema() map[string]any {
	count := map[string]any{"type": "integer", "minimum": 0}
	return object([]string{"phase", "holders", "holders_truncated", "rewritten", "blocked_tenants", "drain_block", "detached_roles", "policy_version"}, map[string]any{
		"phase":             map[string]any{"type": "string", "enum": []string{"retiring", "draining", "deleted"}},
		"holders":           map[string]any{"type": "integer", "minimum": 0, "maximum": 1000},
		"holders_truncated": map[string]any{"type": "boolean"},
		"rewritten":         count,
		"blocked_tenants":   count,
		"drain_block":       map[string]any{"type": "string", "enum": []string{"none", "replacement_retired", "receipt_policy"}},
		"detached_roles":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		"policy_version":    map[string]any{"type": "integer", "minimum": 1},
	})
}

func unknownDescription(keyed bool) string {
	if keyed {
		return "The original command's outcome is unknown; reconcile it by command_id, or retry with the same Idempotency-Key, before another attempt."
	}
	return "The step's outcome is unknown; repeat the same request, which re-reads the catalog and takes whatever step is next."
}
