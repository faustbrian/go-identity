package oauthserverhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func clientRotateSecretWire(cookie string) *identityhttp.WireOperation {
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
	clientID := map[string]any{"type": "string", "pattern": `^managed\.[A-Za-z0-9_-]{22}$`}
	input := object([]string{"clientID", "version", "overlapMicroseconds"}, map[string]any{
		"clientID":            clientID,
		"version":             map[string]any{"type": "integer", "minimum": 1, "maximum": uint64(18446744073709551614)},
		"overlapMicroseconds": map[string]any{"type": "integer", "minimum": 0, "maximum": uint64(86400000000)},
	})
	client := object([]string{"id", "owner", "version", "public", "authenticationMethod", "resource", "deviceAuthorization", "humanCodeExchange", "apiKeyExchange", "redirects", "scopes", "postLogoutRedirects"}, map[string]any{
		"id": clientID, "owner": object([]string{"platformID"}, map[string]any{"platformID": text(1, 128)}),
		"version": version, "public": map[string]any{"const": false}, "authenticationMethod": map[string]any{"const": "client_secret_basic"},
		"resource": text(1, 2048), "deviceAuthorization": boolean, "humanCodeExchange": boolean, "apiKeyExchange": boolean,
		"redirects": array(16, text(1, 2048)), "scopes": array(16, text(1, 128)), "postLogoutRedirects": array(16, text(1, 2048)),
		"workload": object([]string{"tenantID", "id", "accessTTLSeconds"}, map[string]any{
			"tenantID": text(1, 128), "id": text(1, 128), "accessTTLSeconds": map[string]any{"type": "number", "minimum": 1, "maximum": 300},
		}),
		"subjectRegistration": object([]string{"subjectType", "sectorHost", "sectorIdentifierURI", "policyID", "policyVersion"}, map[string]any{
			"subjectType": map[string]any{"type": "string", "enum": []string{"public", "pairwise"}},
			"sectorHost":  text(0, 253), "sectorIdentifierURI": text(0, 2048), "policyID": text(1, 128), "policyVersion": version,
		}),
	})
	success := object([]string{"client", "completion"}, map[string]any{
		"client":               client,
		"clientSecret":         map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": `^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$`, "readOnly": true},
		"predecessorExpiresAt": map[string]any{"type": "string", "format": "date-time", "readOnly": true},
		"completion": object([]string{"outcome", "commandID", "replayed"}, map[string]any{
			"outcome": map[string]any{"const": "committed"}, "commandID": map[string]any{"type": "string", "pattern": `^[A-Za-z0-9_-]{22}$`}, "replayed": boolean,
		}),
	})
	response := func(description string, schema any) map[string]any {
		return map[string]any{"description": description, "content": map[string]any{"application/json": map[string]any{"schema": schema}}}
	}
	responses := map[string]any{"200": response("Committed successor metadata and immutable predecessor expiry for nonzero overlap. Only fresh known commitment reveals the successor secret; keyed replay never does.", success)}
	for status, codes := range map[string][]string{
		"400": {"invalid_request"}, "403": {"authorization_denied", "https_required"}, "404": {"not_found"}, "405": {"method_not_allowed"},
		"409": {"conflict", "in_progress"}, "421": {"misdirected_request"}, "429": {"temporarily_unavailable"},
		"503": {"temporarily_unavailable", "unavailable", "unknown_completion"},
	} {
		responses[status] = response("Redacted denial, not an acknowledged rotation; no secret is returned.", object([]string{"error"}, map[string]any{"error": map[string]any{"type": "string", "enum": codes}}))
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
		"operationId": clientRotateSecretOperation, "responses": responses, "parameters": parameters,
		"description": "Explicit rotation of one exact managed confidential client/version. Owner and tenant are deployment configuration, never request inputs. Requires exact issuer HTTPS Origin, original cookie and stored synchronizer, fresh ordinary password primary, native current management permission and original Idempotency-Key on every retry. overlapMicroseconds is required in [0,86400000000]; no overlap default is inferred. Native authority, overlap retirement, durable recovery and secret generation remain native-owned. Every response is non-cacheable.",
		"security":    []any{map[string]any{"OAuthClientRotateSecretSession": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": input}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "OAuthClientRotateSecretSession", Definition: scheme}}}
}
