package authorizationhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

const permissionCheckScheme = "AuthorizationAdminCookie"

// permissionCheckWire describes the closed handler: the query parameters,
// the decision-only response and the closed error codes.
func permissionCheckWire(cookie session.CookiePolicy) (*identityhttp.WireOperation, error) {
	attributes, err := cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": 256}
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	parameters := []any{
		map[string]any{"name": "subject_kind", "in": "query", "required": true, "schema": map[string]any{"type": "string", "enum": []string{"user", "service-account", "api-key", "group"}}},
		map[string]any{"name": "subject_id", "in": "query", "required": true, "schema": text},
		map[string]any{"name": "action", "in": "query", "required": true, "schema": text},
		map[string]any{"name": "resource_type", "in": "query", "required": true, "schema": text},
		map[string]any{"name": "resource_id", "in": "query", "required": false, "schema": text},
		map[string]any{"name": "revision", "in": "query", "required": false, "schema": map[string]any{"type": "integer", "minimum": 1}, "description": "Canonical positive unsigned decimal catalog revision. Omit it to ask at the current revision, which the answer echoes."},
	}
	errorBody := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "forbidden", "not_found", "method_not_allowed", "revision_conflict", "misdirected_request", "rate_limited", "unavailable"}}})
	decision := object([]string{"decision"}, map[string]any{"decision": object([]string{"outcome", "revision"}, map[string]any{
		"outcome":  map[string]any{"type": "string", "enum": []string{"allow", "deny"}},
		"revision": map[string]any{"type": "integer", "minimum": 1},
	})})
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	responses := map[string]any{"200": map[string]any{"description": "The decision and the revision it was evaluated at, nothing else.", "content": content(decision)}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Closed bounded no-store error.", "content": content(errorBody)}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Bounded ceiling seconds for a known rate rejection.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	definition := map[string]any{
		"operationId": permissionCheckOperation,
		"security":    []any{map[string]any{permissionCheckScheme: []string{}}},
		"parameters":  parameters,
		"responses":   responses,
		"description": "The current original administrator cookie session asks one hypothetical question on the HTTPS host-mapped tenant. The facts are evaluated as written; groups and attributes are not accepted. Authorization headers, request keys, bodies, cross-site requests and navigations are refused. Canonical rate.safe applies before the native owner, which authorizes the actor before it compares the revision. The answer carries only allow or deny and the revision.",
	}
	wire, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	scheme, err := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": attributes.Name, "description": "Exact configured secure original session cookie. No Authorization or fallback credential."})
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return &identityhttp.WireOperation{Definition: wire, SecuritySchemes: []identityhttp.WireComponent{{Name: permissionCheckScheme, Definition: scheme}}}, nil
}

// roleSetWire describes the keyed role set: Idempotency-Key and X-CSRF-Token
// headers, the closed JSON body and the closed responses.
func roleSetWire(cookie session.CookiePolicy, includeScheme bool) (*identityhttp.WireOperation, error) {
	attributes, err := cookie.DeletionAttributes()
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	ids := func(max int) map[string]any {
		return map[string]any{"type": "array", "maxItems": max, "uniqueItems": true, "items": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "description": "Complete sorted set; empty clears it."}
	}
	version := map[string]any{"type": "integer", "minimum": 1}
	decision := object([]string{"outcome", "revision"}, map[string]any{"outcome": map[string]any{"type": "string", "enum": []string{"allow", "deny"}}, "revision": version})
	result := object([]string{"decision"}, map[string]any{
		"decision":          decision,
		"projection":        object([]string{"user_id", "roles", "statement_ids", "revision"}, map[string]any{"user_id": map[string]any{"type": "string"}, "roles": ids(128), "statement_ids": ids(256), "revision": version}),
		"authority_version": version,
	})
	errorBody := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "forbidden", "not_found", "method_not_allowed", "conflict", "catalog_revision_moved", "misdirected_request", "rate_limited", "unavailable"}}})
	unknown := object([]string{"commit_outcome", "command_id"}, map[string]any{"commit_outcome": map[string]any{"const": "unknown"}, "command_id": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$"}})
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	responses := map[string]any{
		"200": map[string]any{"description": "Allow with the target's committed projection and authority version, or an explicit deny without them.", "content": content(result)},
		"202": map[string]any{"description": "The original command's outcome is unknown; reconcile it by command_id before another attempt.", "content": content(unknown)},
	}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Closed bounded no-store error.", "content": content(errorBody)}
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"description": "Bounded ceiling seconds for a known audited rate rejection.", "schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	definition := map[string]any{
		"operationId": roleSetOperation,
		"security":    []any{map[string]any{permissionCheckScheme: []string{}}},
		"parameters": []any{
			map[string]any{"name": "Idempotency-Key", "in": "header", "required": true, "schema": map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "writeOnly": true}},
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
		},
		"requestBody": map[string]any{"required": true, "content": content(object([]string{"user_id", "role_ids", "permission_ids", "expected_version"}, map[string]any{
			"user_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "role_ids": ids(128), "permission_ids": ids(256), "expected_version": version,
		}))},
		"responses":   responses,
		"description": "The current original administrator cookie session, with a fresh password session and a TOTP confirmation under fifteen minutes old, replaces one user's complete direct role and statement assignment on the HTTPS host-mapped tenant. Exact Origin, the stored session CSRF synchronizer and exactly one Idempotency-Key are required; Authorization headers and query strings are refused. Canonical rate.admin applies before the native owner, which rechecks the session inside its protected Work, authorizes the actor, refuses granting or removing anything the actor does not hold, and fences the target's expected version and the catalog revision. A same-key retry returns the original outcome.",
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
		out.SecuritySchemes = []identityhttp.WireComponent{{Name: permissionCheckScheme, Definition: scheme}}
	}
	return out, nil
}
