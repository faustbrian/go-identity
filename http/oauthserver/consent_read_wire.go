package oauthserverhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func consentReadWire(operation, cookie string) *identityhttp.WireOperation {
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	text := func(maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": 1, "maxLength": maximum}
	}
	consentID := map[string]any{"type": "string", "minLength": 22, "maxLength": 22, "pattern": `^[A-Za-z0-9_-]{22}$`}
	item := object([]string{"id", "clientID", "version", "scopes", "grantedAt"}, map[string]any{
		"id": consentID, "clientID": text(128), "version": map[string]any{"type": "integer", "minimum": 1},
		"scopes":    map[string]any{"type": "array", "minItems": 1, "maxItems": 16, "items": text(128)},
		"grantedAt": map[string]any{"type": "string", "format": "date-time"},
	})
	query := func(name string, required bool, schema any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": required, "schema": schema}
	}
	parameters := []any{query("consentID", true, consentID)}
	success := object([]string{"consent"}, map[string]any{"consent": item})
	schemeName := "OAuthConsentGetSession"
	if operation == consentListOperation {
		schemeName = "OAuthConsentListSession"
		parameters = []any{query("limit", true, map[string]any{"type": "integer", "minimum": 1, "maximum": 64}), query("cursor", false, text(512))}
		success = object([]string{"page"}, map[string]any{"page": map[string]any{"type": "array", "maxItems": 64, "items": item}, "nextCursor": text(512)})
	}
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response("Current own-consent projection, never cached.", success)}
	for status, codes := range map[string][]string{
		"400": {"invalid_request"}, "403": {"authorization_denied", "https_required"}, "404": {"not_found"}, "405": {"method_not_allowed"},
		"421": {"misdirected_request"}, "429": {"temporarily_unavailable"}, "503": {"temporarily_unavailable", "unavailable"},
	} {
		responses[status] = response("Redacted denial with no consent data.", object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": codes}}))
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "GET"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": `^[0-9]+$`}}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": operation, "parameters": parameters, "responses": responses,
		"description": "Read only the current authenticated subject's approvals on trusted issuer HTTPS. The original host session cookie and shared safe admission precede native ownership checks. No request body or alternative credentials.",
		"security":    []any{map[string]any{schemeName: []string{}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
