package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func selfRevokeSetWire(cookie, operation string) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	identifier := map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[!-~]{1,128}$"}
	command := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	version := map[string]any{"type": "string", "minLength": 1, "maxLength": 20, "pattern": "^[1-9][0-9]{0,19}$", "description": "Canonical positive base-10 uint64 string, at most 18446744073709551615. No signs, whitespace or leading zeros. Strings preserve exact versions in JavaScript clients."}
	recovery := object([]string{"commandID", "tenantID", "userID", "actorID", "actorKind", "operationID", "recordID"}, map[string]any{"commandID": command, "tenantID": identifier, "userID": identifier, "actorID": identifier, "actorKind": map[string]any{"const": "user"}, "operationID": map[string]any{"const": operation}, "recordID": identifier})
	outcome := map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}}
	success := object([]string{"commandID", "commitOutcome", "recovery", "revokedCount", "subjectVersion", "sessionVersion", "currentSessionRevoked"}, map[string]any{
		"commandID": command, "commitOutcome": map[string]any{"const": "committed"}, "recovery": recovery,
		"revokedCount": map[string]any{"type": "integer", "minimum": 0, "maximum": 100000}, "subjectVersion": version, "sessionVersion": version, "currentSessionRevoked": map[string]any{"type": "boolean"},
	})
	failure := object([]string{"error", "commitOutcome"}, map[string]any{"error": map[string]any{"type": "string", "enum": []string{"invalid_request", "unauthenticated", "denied", "not_found", "method_not_allowed", "misdirected_request", "rate_limited", "unavailable", "conflict", "in_progress"}}, "commandID": command, "commitOutcome": outcome, "recovery": recovery})
	responses := map[string]any{"200": map[string]any{"description": "One native set committed. Count is bounded; subjectVersion is the unchanged authoritative user CAS version, sessionVersion is the source successor. The source survives unless revoke-all explicitly included it, in which case only the configured original transport is cleared.", "content": content(success)}}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted failure without success metadata or cookie changes. Known original command, outcome and exact recovery locator are retained. Unknown is not rollback or permission to automatically retry.", "content": content(failure)}
	}
	responses["405"].(map[string]any)["headers"] = map[string]any{"Allow": map[string]any{"schema": map[string]any{"const": "POST"}}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[1-9][0-9]*$"}}}
	required := []string{"currentSessionID"}
	properties := map[string]any{"currentSessionID": identifier}
	scheme := "SelfRevokeOtherOriginalCookie"
	if operation == selfRevokeAllOperation {
		responses["200"].(map[string]any)["headers"] = map[string]any{"Set-Cookie": map[string]any{"description": "Exact configured session and optional synchronizer deletion tuples only after committed includeCurrent=true; absent when the source survives.", "schema": map[string]any{"type": "string"}}}
		required = append(required, "includeCurrent", "expectedSubjectVersion")
		properties["includeCurrent"] = map[string]any{"type": "boolean", "description": "Required explicit source disposition. False preserves original credential, lifetime and authentication timestamps."}
		properties["expectedSubjectVersion"] = version
		scheme = "SelfRevokeAllOriginalCookie"
	}
	definition, _ := json.Marshal(map[string]any{
		"operationId": operation,
		"description": "Opt-in fresh ordinary-cookie self-service revocation with exact authenticated currentSessionID, original stored synchronizer, exact trusted mapped HTTPS Origin and shared secret IP/subject admission. No client command/key, user/tenant overrides, query, form, bearer, child/account cookie, admin bypass or automatic mutation retry. Recover an ambiguous original through the existing guarded native session recovery port before another mutation.",
		"security":    []any{map[string]any{scheme: []string{}}},
		"parameters": []any{
			map[string]any{"in": "header", "name": "Origin", "required": true, "schema": map[string]any{"type": "string", "maxLength": 2048}},
			map[string]any{"in": "header", "name": "X-CSRF-Token", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
		},
		"requestBody": map[string]any{"required": true, "content": content(object(required, properties))}, "responses": responses,
	})
	security, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: scheme, Definition: security}}}
}
