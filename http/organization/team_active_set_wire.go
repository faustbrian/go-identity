package organizationhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

func activeTeamSetWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, fields map[string]any) any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	content := func(schema any) any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	required, fields := teamActiveSelectionFields()
	failure := object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "forbidden", "last_owner", "conflict", "limit_exceeded", "unavailable", "outcome_unknown", "rate_limited", "misdirected_request", "not_found", "method_not_allowed"}}})
	responses := map[string]any{"200": map[string]any{"description": "Only the persisted team or explicit none for the exact original session. A preference is not an authority grant; no session, cookie or credential is returned.", "content": content(object(required, fields))}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted no-store failure without a selection. Retain the unchanged original key and intent after uncertainty; no automatic redispatch.", "content": content(failure)}
	}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"type": "string", "const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[1-9][0-9]*$"}}}
	header := func(name string, schema any, description string) any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema, "description": description}
	}
	const schemeName = "OrganizationActiveTeamCookie"
	definition, _ := json.Marshal(map[string]any{
		"operationId": string(organization.TeamActiveSet),
		"description": "Explicitly selected original ordinary-cookie active-team preference. Native current session, stored synchronizer, team membership and keyed transaction authority remain mandatory. No Authorization, query selectors, caller tenant, actor or organization; no fallback, cookie mutation, authority grant or automatic retry. Responses are no-store and nosniff.",
		"security":    []any{map[string]any{schemeName: []string{}}},
		"parameters": []any{
			header("Origin", map[string]any{"type": "string", "minLength": 1, "maxLength": 2048}, "Exact configured HTTPS origin bound to the mapped request origin. No Referer fallback."),
			header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}, "Original stored-session synchronizer; native owns cryptographic validation and lifetime, with no independent transport token age."),
			header("Idempotency-Key", map[string]any{"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[!#$%&'*+.^_`|~A-Za-z0-9-]+$", "writeOnly": true}, "One unchanged original key. Retain it and the exact team-or-null intent for reconciliation."),
		},
		"requestBody": map[string]any{"required": true, "content": content(object(required, fields))},
		"responses":   responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Singleton original ordinary-session cookie for the selected native owner. No Authorization or alternate session credential fallback."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
