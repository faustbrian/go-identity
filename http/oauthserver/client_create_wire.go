package oauthserverhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func clientCreateWire(cookie string) *identityhttp.WireOperation {
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	text := func(minimum, maximum int) map[string]any {
		return map[string]any{"type": "string", "minLength": minimum, "maxLength": maximum}
	}
	array := func(minimum, maximum int, item any) map[string]any {
		return map[string]any{"type": "array", "minItems": minimum, "maxItems": maximum, "uniqueItems": true, "items": item}
	}
	boolean := map[string]any{"type": "boolean"}
	redirects := array(1, 16, text(1, 2048))
	scopes := array(1, 16, text(1, 128))
	logout := array(0, 16, text(1, 2048))
	input := object([]string{"public", "redirects", "scopes", "postLogoutRedirects"}, map[string]any{
		"public": boolean, "redirects": redirects, "scopes": scopes, "postLogoutRedirects": logout,
	})
	client := object([]string{"id", "owner", "version", "public", "authenticationMethod", "resource", "deviceAuthorization", "humanCodeExchange", "apiKeyExchange", "redirects", "scopes", "postLogoutRedirects"}, map[string]any{
		"id":      map[string]any{"type": "string", "pattern": `^managed\.[A-Za-z0-9_-]{22}$`},
		"owner":   object([]string{"platformID"}, map[string]any{"platformID": text(1, 128)}),
		"version": map[string]any{"type": "integer", "minimum": 1}, "public": boolean,
		"authenticationMethod": map[string]any{"type": "string", "enum": []string{"none", "client_secret_basic"}},
		"resource":             text(1, 2048), "deviceAuthorization": map[string]any{"const": false}, "humanCodeExchange": boolean, "apiKeyExchange": boolean,
		"redirects": redirects, "scopes": scopes, "postLogoutRedirects": logout,
	})
	success := object([]string{"client", "completion"}, map[string]any{
		"client":       client,
		"clientSecret": map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": `^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`, "readOnly": true},
		"completion": object([]string{"outcome", "commandID", "replayed"}, map[string]any{
			"outcome": map[string]any{"const": "committed"}, "commandID": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_-]{22}$`}, "replayed": boolean,
		}),
	})
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response("Committed creation metadata. Only fresh confidential issuance discloses a secret, once; public and replay never do.", success)}
	for status, codes := range map[string][]string{
		"400": {"invalid_request", "invalid_scope"}, "403": {"authorization_denied", "https_required"}, "404": {"not_found"}, "405": {"method_not_allowed"},
		"409": {"conflict", "in_progress"}, "421": {"misdirected_request"}, "429": {"temporarily_unavailable"}, "503": {"temporarily_unavailable", "unavailable", "unknown_completion"},
	} {
		responses[status] = response("Redacted denial, not an acknowledged creation.", object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": codes}}))
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": `^[0-9]+$`}}}
	parameters := []any{}
	for _, header := range []struct {
		name   string
		schema any
	}{
		{"Origin", text(1, 2048)}, {"X-CSRF-Token", map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_-]{43}$`}}, {"Idempotency-Key", text(1, 256)},
	} {
		parameters = append(parameters, map[string]any{"name": header.name, "in": "header", "required": true, "schema": header.schema})
	}
	definition, _ := json.Marshal(map[string]any{
		"operationId": clientCreateOperation, "responses": responses, "parameters": parameters,
		"description": "Explicit managed default-subject browser Basic/public creation. Owner and tenant are deployment configuration, never request inputs. Requires exact issuer HTTPS Origin, original cookie and synchronizer, fresh ordinary password primary, native current management permission and original Idempotency-Key. Native configured redirect and scope ceilings remain authoritative. No device, workload, pairwise or dynamic registration is selected. Every response is non-cacheable.",
		"security":    []any{map[string]any{"OAuthClientCreateSession": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": input}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "OAuthClientCreateSession", Definition: scheme}}}
}
