package oauthhttp

import (
	"encoding/json"
	"math"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func providerRefreshWire(cookie string, origin identityhttp.Origin) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	text := func(min, max int) map[string]any {
		return map[string]any{"type": "string", "minLength": min, "maxLength": max}
	}
	version := func(max uint64) map[string]any {
		return map[string]any{"type": "integer", "minimum": 1, "maximum": max}
	}
	header := func(name string, schema any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": content(schema)}
	}
	failure := func(code string) map[string]any {
		return object([]string{"error"}, map[string]any{"error": map[string]any{"const": code}})
	}
	request := object([]string{"accountID", "expectedTokenVersion"}, map[string]any{
		"accountID": text(1, 128), "expectedTokenVersion": version(math.MaxUint64 - 1),
	})
	receipt := object([]string{"commandID", "beforeVersion", "afterVersion", "outcome"}, map[string]any{
		"commandID": text(22, 22), "beforeVersion": version(math.MaxUint64 - 1), "afterVersion": version(math.MaxUint64),
		"outcome": map[string]any{"enum": []string{"refreshed", "revoked"}}, "accessExpiresAt": map[string]any{"type": "string", "format": "date-time"},
	})
	unknown := object([]string{"error", "commandID"}, map[string]any{
		"error": map[string]any{"const": "unknown"}, "commandID": text(22, 22),
	})
	responses := map[string]any{
		"200": response("Original committed receipt; revoked grants have no access expiry.", receipt),
		"400": response("Invalid request.", failure("invalid_request")), "403": response("Refresh denied.", failure("denied")),
		"409": response("The selected native grant version conflicts.", failure("conflict")),
		"429": response("The shared provider budget is exhausted.", failure("rate_limited")),
		"202": response("The original outcome is not known yet; repeat the same account and version, which never start a second possible exchange.", unknown),
		"503": response("An outage with no known outcome.", failure("unavailable")),
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	const schemeName = "ProviderRefreshSession"
	definition, _ := json.Marshal(map[string]any{
		"operationId": providerRefreshOperation,
		"description": "Refresh an owned stored grant through the selected provider. No Idempotency-Key, provider input, credentials or session output. A repeated account/version identifies the original attempt, not a new refresh.",
		"parameters":  []any{header("Origin", map[string]any{"const": origin}), header("X-CSRF-Token", text(43, 43))},
		"security":    []any{map[string]any{schemeName: []string{}}}, "responses": responses,
		"requestBody": map[string]any{"required": true, "content": content(request)},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
