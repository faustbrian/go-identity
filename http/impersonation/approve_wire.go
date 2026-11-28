package impersonationhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func approveWire(cookie string, requiredApprovals int) *identityhttp.WireOperation {
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$"}
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	request := object([]string{"grantID", "expectedVersion", "reason"}, map[string]any{
		"grantID":         id,
		"expectedVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": requiredApprovals},
		"reason":          map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "writeOnly": true, "description": "Private non-blank reason, at most 1024 UTF-8 bytes."},
	})
	grantStatus := map[string]any{"type": "string", "enum": []string{"pending_approval", "approved"}}
	if requiredApprovals == 1 {
		grantStatus = map[string]any{"type": "string", "const": "approved"}
	}
	grant := object([]string{"grantID", "status", "version", "requiredApprovals"}, map[string]any{
		"grantID": id, "status": grantStatus,
		"version":           map[string]any{"type": "integer", "minimum": 2, "maximum": requiredApprovals + 1},
		"requiredApprovals": map[string]any{"type": "integer", "const": requiredApprovals},
	})
	success := object([]string{"commitOutcome", "commandID", "grant"}, map[string]any{
		"commitOutcome": map[string]any{"type": "string", "const": "committed"}, "commandID": id, "grant": grant,
	})
	failure := object([]string{"commitOutcome", "error"}, map[string]any{
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "committed", "unknown", "not_committed", "conflict", "in_progress"}},
		"commandID":     id,
		"error":         map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "unavailable", "rate_limited", "misdirected_request"}},
	})
	responses := map[string]any{"200": map[string]any{"description": "Original committed approval metadata, pending below quorum and approved at quorum; no credentials or cookies.", "content": content(success)}}
	for _, status := range []string{"400", "403", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted error without grant metadata; only exactly validated command correlation.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{
		"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"},
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{
		"schema": map[string]any{"type": "integer", "minimum": 1, "maximum": 60},
	}}
	header := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"in": "header", "name": name, "required": true, "schema": schema}
	}
	const securityName = "ImpersonationApprovalCookie"
	operation := map[string]any{
		"operationId": approveOperation.OperationID,
		"description": "Approve one exact pending grant version using an independent ordinary administrator cookie, its stored synchronizer and the shared administrative quota. The Idempotency-Key binds the grant, predecessor and private reason. Exact retries return that original decision, not the latest grant state; no additional effect, activation or credentials.",
		"security":    []any{map[string]any{securityName: []string{}}},
		"parameters": []any{
			header("Origin", map[string]any{"type": "string"}),
			header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}),
			header("Idempotency-Key", map[string]any{"type": "string", "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}),
		},
		"requestBody": map[string]any{"required": true, "content": content(request)}, "responses": responses,
	}
	definition, _ := json.Marshal(operation)
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Original ordinary independent administrator cookie."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: securityName, Definition: scheme}}}
}
