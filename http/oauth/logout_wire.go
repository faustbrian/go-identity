package oauthhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// logoutUnknown is the 503 body for a lost commit acknowledgement on either route.
func logoutUnknown() map[string]any {
	return map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error", "commandID"}, "properties": map[string]any{
		"error": map[string]any{"const": "unknown"}, "commandID": map[string]any{"type": "string", "minLength": 22, "maxLength": 22}}}
}

func logoutWireHelpers() (func([]string, map[string]any) map[string]any, func(string, any) map[string]any, func(...string) map[string]any) {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	failure := func(codes ...string) map[string]any {
		return object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": codes}})
	}
	return object, response, failure
}

func logoutStartWire(cookie string, origin identityhttp.Origin) *identityhttp.WireOperation {
	object, response, failure := logoutWireHelpers()
	text := func(min, max int) map[string]any {
		return map[string]any{"type": "string", "minLength": min, "maxLength": max}
	}
	header := func(name string, schema any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	request := object([]string{"provider"}, map[string]any{"provider": text(1, 128), "finalRedirect": map[string]any{"type": "string", "format": "uri", "maxLength": 2048}})
	result := map[string]any{"oneOf": []any{
		object([]string{"outcome", "redirect"}, map[string]any{"outcome": map[string]any{"const": "provider_redirect"}, "redirect": map[string]any{"type": "string", "format": "uri", "maxLength": 8192}}),
		object([]string{"outcome"}, map[string]any{"outcome": map[string]any{"const": "local_only"}}),
	}}
	unknown := logoutUnknown()
	responses := map[string]any{
		"200": response("The local session is revoked. provider_redirect carries the provider end-session URL; local_only means the provider offers no logout, is disabled or was re-profiled. The session cookie is cleared.", result),
		"400": response("Invalid request, or a final redirect outside the exact allowlist.", failure("invalid_request")),
		"403": response("The cookie, synchronizer token, provider link or policy was denied.", failure("denied")),
		"202": response("The original outcome is not known yet; repeat with the same key.", unknown),
		"409": response("The original keyed request conflicts.", failure("conflict")),
		"429": response("The provider request budget is exhausted.", failure("rate_limited")),
		"503": response("An outage with no known outcome.", failure("unavailable")),
	}
	responses["200"].(map[string]any)["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Deletion of the session cookie.", "schema": text(1, 4096)}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	const scheme = "OAuthLogoutSession"
	definition, _ := json.Marshal(map[string]any{
		"operationId": logoutStartOperation,
		"description": "Sign out of the current OAuth session and start RP-Initiated Logout at its provider. The session must have been issued by the named provider. A revoked cookie can only replay its original keyed request. No id_token_hint is sent.",
		"parameters":  []any{header("Origin", map[string]any{"const": origin}), header("X-CSRF-Token", text(43, 43)), header("Idempotency-Key", text(1, 256))},
		"security":    []any{map[string]any{scheme: []string{}}}, "responses": responses,
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": request}}},
	})
	security, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: scheme, Definition: security}}}
}

func logoutCompleteWire() *identityhttp.WireOperation {
	object, response, failure := logoutWireHelpers()
	query := func(name string, required bool) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": required, "schema": map[string]any{"type": "string", "maxLength": 2048}}
	}
	responses := map[string]any{
		"200": response("Logout completed without a final page. provider_error and timeout never redirect, and provider error text is never returned.",
			object([]string{"outcome"}, map[string]any{"outcome": map[string]any{"type": "string", "enum": []string{"provider_complete", "provider_error", "timeout"}}})),
		"303": map[string]any{"description": "Logout completed; redirect to the exact allowlisted final page selected at start.",
			"headers": map[string]any{"Location": map[string]any{"schema": map[string]any{"type": "string", "format": "uri"}}}},
		"400": response("Malformed return.", failure("invalid_request")),
		"403": response("Unknown, consumed or foreign-origin state.", failure("denied")),
		"409": response("A concurrent completion of the same state with a different provider result.", failure("conflict")),
		"429": response("The callback budget is exhausted.", failure("rate_limited")),
		"202": response("The outcome is not known yet; no redirect. Repeat the same return.", logoutUnknown()),
		"503": response("An outage with no known outcome; no redirect.", failure("unavailable")),
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": logoutCompleteOperation,
		"description": "The provider's return after RP-Initiated Logout. Consumes the one-use state once, on the origin it was issued for.",
		"parameters":  []any{query("state", true), query("error", false), query("error_description", false), query("error_uri", false)},
		"responses":   responses,
	})
	return &identityhttp.WireOperation{Definition: definition}
}
