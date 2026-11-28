package impersonationhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func revokeWire(cookie string, maximumVersion uint64) *identityhttp.WireOperation {
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$"}
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	request := object([]string{"grantID", "expectedVersion", "reason"}, map[string]any{
		"grantID":         id,
		"expectedVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": maximumVersion},
		"reason":          map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "writeOnly": true, "description": "Private non-blank reason, at most 1024 UTF-8 bytes."},
	})
	grant := object([]string{"grantID", "status", "version"}, map[string]any{
		"grantID": id,
		"status":  map[string]any{"type": "string", "const": "revoked"},
		"version": map[string]any{"type": "integer", "minimum": 2, "maximum": maximumVersion + 1},
	})
	success := object([]string{"commitOutcome", "commandID", "grant"}, map[string]any{
		"commitOutcome": map[string]any{"type": "string", "const": "committed"}, "commandID": id, "grant": grant,
	})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "committed", "unknown", "not_committed", "conflict", "in_progress"}},
		"commandID":     id,
		"error":         map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "unavailable", "rate_limited", "misdirected_request"}},
	})
	responses := map[string]any{
		"200": map[string]any{"description": "Committed terminal grant metadata; no credentials or cookies.", "content": content(success)},
	}
	for _, status := range []string{"400", "403", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted error without grant metadata; verified command correlation only.", "content": content(failure)}
	}
	// The shared CORS guard may reject a foreign Origin before the handler.
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{
		"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"},
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{
		"schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 60},
	}}
	const securityName = "ImpersonationRevocationCookie"
	operation := map[string]any{
		"operationId": revokeOperation.OperationID,
		"description": "Revoke one exact grant version using an ordinary administrator session and stored synchronizer. Idempotency-Key is forbidden. An unknown outcome is not retried automatically.",
		"security":    []any{map[string]any{securityName: []string{}}},
		"parameters": []any{
			map[string]any{"in": "header", "name": "Origin", "required": true, "schema": map[string]any{"type": "string"}},
			map[string]any{"in": "header", "name": "X-CSRF-Token", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
		},
		"requestBody": map[string]any{"required": true, "content": content(request)}, "responses": responses,
	}
	definition, _ := json.Marshal(operation)
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Original ordinary administrator cookie."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: securityName, Definition: scheme}}}
}
