package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func privacyDownloadWire(operation, cookie string, issue bool) *identityhttp.WireOperation {
	content := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	object := func(properties map[string]any, required ...string) map[string]any {
		return map[string]any{"type": "object", "properties": properties, "required": required, "additionalProperties": false}
	}
	header := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": true, "schema": schema}
	}
	job := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	proof := map[string]any{"type": "string", "minLength": 1, "maxLength": 8192}
	version := map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)}
	parameters := []any{header("Origin", map[string]any{"type": "string", "maxLength": 2048})}
	request := object(map[string]any{"jobID": job, "capability": proof}, "jobID", "capability")
	success := map[string]any{
		"description": "The complete identity-portable-json-v1 document after acknowledged one-use spending. The digest covers the plaintext, not the encrypted archive.",
		"content":     content(map[string]any{"type": "object"}),
		"headers": map[string]any{
			"Content-Length": map[string]any{"required": true, "schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 1 << 30}},
			"Content-Digest": map[string]any{"required": true, "schema": map[string]any{"type": "string", "pattern": "^sha-256=:[A-Za-z0-9+/]{43}=:$"}},
		},
	}
	description := "Download an already-ready export using an original fresh password cookie, exact Origin and a single-use capability. Idempotency-Key is forbidden."
	if issue {
		description = "Issue or rotate a single-use capability for an already-ready export with the original fresh password cookie, exact Origin and stored CSRF synchronizer. Idempotency-Key is forbidden."
		parameters = append(parameters, header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}))
		request = object(map[string]any{"jobID": job, "expectedVersion": version, "audience": map[string]any{"type": "string", "minLength": 1, "maxLength": 512}}, "jobID", "expectedVersion", "audience")
		success = map[string]any{"description": "Newly acknowledged issuance; no export bytes.", "content": content(object(map[string]any{
			"capability": proof, "expiresAt": map[string]any{"type": "string", "format": "date-time"}, "version": version,
		}, "capability", "expiresAt", "version"))}
	}
	failure := content(object(map[string]any{"error": map[string]any{"type": "string"}}, "error"))
	responses := map[string]any{"200": success}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted failure without a proof, archive or checksum.", "content": failure}
	}
	originFailure := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"] = map[string]any{"description": "Origin or authorization denied.", "content": map[string]any{"application/json": failure["application/json"], "text/plain": originFailure}}
	responses["408"] = map[string]any{"description": "Canceled during origin admission.", "content": map[string]any{"text/plain": originFailure}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	// Each descriptor owns its OpenAPI components and may be composed alone.
	schemeName := "PrivacyExportDownloadCookie"
	if issue {
		schemeName = "PrivacyExportIssueCookie"
	}
	definition, _ := json.Marshal(map[string]any{
		"operationId": operation, "description": description, "parameters": parameters, "responses": responses,
		"requestBody": map[string]any{"required": true, "content": content(request)}, "security": []any{map[string]any{schemeName: []string{}}},
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: schemeName, Definition: scheme}}}
}
