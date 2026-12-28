package oauthhttp

import (
	"encoding/json"
	"math"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func accountUnlinkWire(cookie string, origin identityhttp.Origin, revocation bool) *identityhttp.WireOperation {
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
	request := object([]string{"accountID", "expectedVersion", "revokeProvider", "proofID"}, map[string]any{
		"accountID": text(1, 128), "expectedVersion": version(math.MaxUint64 - 1),
		"revokeProvider": map[string]any{"const": false}, "proofID": text(22, 128),
	})
	receipt := object([]string{"localOutcome", "providerOutcome", "version"}, map[string]any{
		"localOutcome": map[string]any{"const": "unlinked"}, "providerOutcome": map[string]any{"const": "not_requested"},
		"version": version(math.MaxUint64),
	})
	success := "Original committed local unlink, with no provider revocation."
	description := "Unlink an owned social account using the original password verification locator. This selected profile supports local unlink only. After session invalidation, the same signed-in user can recover the original receipt using the original key and input; this cannot start a second mutation."
	if revocation {
		request["properties"].(map[string]any)["revokeProvider"] = map[string]any{"type": "boolean"}
		receipt["properties"].(map[string]any)["providerOutcome"] = map[string]any{"enum": []string{"not_requested", "pending"}}
		success = "Original committed local unlink; pending is not provider acknowledgement."
		description = "Unlink an owned social account using the original password verification locator. An explicit provider revocation request schedules the original supported refresh grant after local commit. The same signed-in user can recover the original receipt using the original key and input; this never starts a second mutation."
	}
	unknown := object([]string{"error", "commandID"}, map[string]any{
		"error": map[string]any{"const": "unknown"}, "commandID": text(22, 22),
	})
	responses := map[string]any{
		"200": response(success, receipt),
		"400": response("Invalid request or unsupported provider revocation.", failure("invalid_request")),
		"403": response("The current cookie, synchronizer, or operation authority was denied.", failure("denied")),
		"409": response("The original request or optimistic version conflicts.", failure("conflict")),
		"429": response("The shared request budget is exhausted.", failure("rate_limited")),
		"202": response("The original outcome is not known yet; repeat the same request.", unknown),
		"503": response("An outage with no known outcome.", failure("unavailable")),
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	const schemeName = "AccountUnlinkSession"
	definition, _ := json.Marshal(map[string]any{
		"operationId": accountUnlinkOperation,
		"description": description,
		"parameters":  []any{header("Origin", map[string]any{"const": origin}), header("X-CSRF-Token", text(43, 43)), header("Idempotency-Key", text(1, 256))},
		"security":    []any{map[string]any{schemeName: []string{}}}, "responses": responses,
		"requestBody": map[string]any{"required": true, "content": content(request)},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
