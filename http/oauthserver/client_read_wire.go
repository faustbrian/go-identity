package oauthserverhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func clientReadWire(operation, cookie string) *identityhttp.WireOperation {
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	array := func(maximum int, item any) map[string]any {
		return map[string]any{"type": "array", "maxItems": maximum, "items": item}
	}
	version := map[string]any{"type": "integer", "minimum": 1}
	boolean := map[string]any{"type": "boolean"}
	clientID := map[string]any{"type": "string", "minLength": 30, "maxLength": 30, "pattern": `^managed\.[A-Za-z0-9_-]{22}$`}
	workload := object([]string{"tenantID", "id", "accessTTLSeconds"}, map[string]any{
		"tenantID": text(1, 128), "id": text(1, 128), "accessTTLSeconds": map[string]any{"type": "number", "minimum": 1, "maximum": 300},
	})
	subject := object([]string{"subjectType", "sectorHost", "sectorIdentifierURI", "policyID", "policyVersion"}, map[string]any{
		"subjectType": map[string]any{"type": "string", "enum": []string{"public", "pairwise"}},
		"sectorHost":  text(0, 253), "sectorIdentifierURI": text(0, 2048), "policyID": text(1, 128), "policyVersion": version,
	})
	item := object([]string{"id", "owner", "version", "public", "authenticationMethod", "resource", "deviceAuthorization", "humanCodeExchange", "apiKeyExchange", "redirects", "scopes", "postLogoutRedirects"}, map[string]any{
		"id": clientID, "owner": object([]string{"platformID"}, map[string]any{"platformID": text(1, 128)}),
		"version": version, "public": boolean,
		"authenticationMethod": map[string]any{"type": "string", "enum": []string{"none", "client_secret_basic"}},
		"resource":             text(1, 2048), "deviceAuthorization": boolean, "humanCodeExchange": boolean, "apiKeyExchange": boolean,
		"redirects": array(16, text(1, 2048)), "scopes": array(16, text(1, 128)), "postLogoutRedirects": array(16, text(1, 2048)),
		"workload": workload, "subjectRegistration": subject,
	})
	query := func(name string, required bool, schema any) map[string]any {
		return map[string]any{"name": name, "in": "query", "required": required, "schema": schema}
	}
	parameters := []any{query("clientID", true, clientID)}
	success := object([]string{"client"}, map[string]any{"client": item})
	schemeName := "OAuthClientGetSession"
	if operation == clientListOperation {
		schemeName = "OAuthClientListSession"
		parameters = []any{query("limit", true, map[string]any{"type": "integer", "minimum": 1, "maximum": 100}), query("cursor", false, text(1, 512))}
		success = object([]string{"page"}, map[string]any{"page": array(100, item), "nextCursor": text(1, 512)})
	}
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response("Current private managed-client metadata, never cached or authorization evidence.", success)}
	for status, codes := range map[string][]string{
		"400": {"invalid_request"}, "403": {"authorization_denied", "https_required"}, "404": {"not_found"}, "405": {"method_not_allowed"},
		"421": {"misdirected_request"}, "429": {"temporarily_unavailable"}, "503": {"temporarily_unavailable", "unavailable"},
	} {
		responses[status] = response("Redacted denial with no private client metadata.", object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": codes}}))
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "GET"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": `^[0-9]+$`}}}
	definition, _ := json.Marshal(map[string]any{
		"operationId": operation, "parameters": parameters, "responses": responses,
		"description": "Read private managed-client metadata on exact issuer HTTPS with the original host session cookie. Native current owner/admin policy and sealed pagination remain authoritative; owner and tenant are deployment configuration, never request inputs. No body, alternative credentials, CSRF or idempotency key.",
		"security":    []any{map[string]any{schemeName: []string{}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
