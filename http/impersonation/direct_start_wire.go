package impersonationhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func directStartWire(cookie string) *identityhttp.WireOperation {
	id := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$"}
	text := map[string]any{"type": "string", "minLength": 1, "maxLength": 128}
	object := func(required []string, fields map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": fields}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	request := object([]string{"targetID", "reason", "scope", "durationSeconds"}, map[string]any{
		"targetID": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[^\\x00-\\x20\\x7f]+$", "description": "Exact target user ID, at most 128 UTF-8 bytes."},
		"reason":   map[string]any{"type": "string", "minLength": 1, "maxLength": 1024, "writeOnly": true, "description": "Private non-blank reason, at most 1024 UTF-8 bytes."},
		"scope": map[string]any{"type": "array", "minItems": 1, "maxItems": 64, "uniqueItems": true,
			"items": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]+$"}},
		"durationSeconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 900},
	})
	success := object([]string{"started", "credentialIssued", "commitOutcome", "commandID", "grantID", "actorID", "targetID"}, map[string]any{
		"started":          map[string]any{"type": "boolean", "const": true},
		"credentialIssued": map[string]any{"type": "boolean", "description": "True only when both child cookies are issued by the original acknowledged invocation; false for metadata-only replay."},
		"commitOutcome":    map[string]any{"type": "string", "const": "committed"},
		"commandID":        id, "grantID": id, "actorID": text, "targetID": text,
	})
	failure := object([]string{"started", "credentialIssued", "commitOutcome", "error"}, map[string]any{
		"started": map[string]any{"type": "boolean", "const": false}, "credentialIssued": map[string]any{"type": "boolean", "const": false},
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "committed", "unknown", "not_committed", "conflict", "in_progress"}},
		"commandID":     id,
		"error":         map[string]any{"type": "string", "enum": []string{"invalid_request", "denied", "conflict", "unavailable", "rate_limited", "misdirected_request", "not_found", "method_not_allowed"}},
	})
	responses := map[string]any{"200": map[string]any{
		"description": "Original active grant metadata. Only the original acknowledged invocation issues both child cookies together with credentialIssued=true. An exact metadata-only replay returns credentialIssued=false and no Set-Cookie headers; it neither replaces nor clears cookies. No bearer or synchronizer appears in JSON.",
		"content":     content(success),
		"headers": map[string]any{"Set-Cookie": map[string]any{
			"description": "Present only as the complete pair: " + ChildCookieName + " (Secure, HttpOnly, SameSite=Strict, Path=/) and " + ChildCSRFCookieName + " (Secure, SameSite=Strict, Path=/), each Max-Age=900. Never present for metadata-only replay.",
			"schema":      map[string]any{"type": "string"},
		}},
	}}
	for _, status := range []string{"400", "403", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted failure without success metadata or cookies. Command correlation is disclosed only after successful authenticated admission and exact native receipt validation.", "content": content(failure)}
	}
	responses["403"].(map[string]any)["content"].(map[string]any)["text/plain"] = map[string]any{
		"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"},
	}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{
		"description": "Audited shared administrative quota retry delay, in whole seconds.",
		"schema":      map[string]any{"type": "integer", "minimum": 1, "maximum": 60},
	}}
	header := func(name string, schema map[string]any) map[string]any {
		return map[string]any{"in": "header", "name": name, "required": true, "schema": schema}
	}
	const securityName = "ImpersonationDirectStartCookie"
	operation := map[string]any{
		"operationId": startOperation.OperationID,
		"description": "Explicit no-approval Start profile using an ordinary administrator cookie, its stored synchronizer, current exact-target authorization and the shared audited quota. The Idempotency-Key binds the exact target, canonical scope, private reason and duration. There is no preceding grant, expected version or approval-count input. Exact retries return original metadata without new credentials or effects. Uncertain outcomes do not issue credentials.",
		"security":    []any{map[string]any{securityName: []string{}}},
		"parameters": []any{
			header("Origin", map[string]any{"type": "string"}),
			header("X-CSRF-Token", map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}),
			header("Idempotency-Key", map[string]any{"type": "string", "pattern": "^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}$"}),
		},
		"requestBody": map[string]any{"required": true, "content": content(request)}, "responses": responses,
	}
	definition, _ := json.Marshal(operation)
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie, "description": "Original ordinary administrator cookie; never a child credential."})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: securityName, Definition: scheme}}}
}
