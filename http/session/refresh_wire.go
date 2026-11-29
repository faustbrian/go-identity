package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewRefreshOperation returns the opt-in canonical operation and its closed
// wire schema. Add it to the selected identity/session feature alongside get
// and signout; it is not registered or selected by default.
func NewRefreshOperation(c RefreshConfig) (identityhttp.OperationDescriptor, error) {
	handler, err := NewRefreshHandler(c)
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op, err := identityhttp.NewCanonicalOperation(identityhttp.CanonicalOperationConfig{
		Owner: "identity/session", OperationID: refreshOperation, Handler: handler, MaximumSerializedBytes: 4096,
		CSRF: identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny},
	})
	if err != nil {
		return identityhttp.OperationDescriptor{}, err
	}
	op.Wire = refreshWire(c)
	return op, nil
}

func refreshWire(c RefreshConfig) *identityhttp.WireOperation {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	content := func(schema any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	version := map[string]any{"type": "integer", "minimum": 1}
	command := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	errorSchema := object([]string{"commitOutcome", "error"}, map[string]any{
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}},
		"commandID":     command, "error": map[string]any{"type": "string", "minLength": 1, "maxLength": 64},
	})
	responses := map[string]any{
		"200": map[string]any{
			"description": "Confirmed new session rotation. Credential-free JSON; replacement credentials are in two separate Set-Cookie fields.",
			"content": content(object([]string{"version", "commandID", "commitOutcome"}, map[string]any{
				"version": version, "commandID": command, "commitOutcome": map[string]any{"const": "committed"},
			})),
			"headers": map[string]any{"Set-Cookie": map[string]any{
				"description": "Secure host-only replacement session and readable synchronizer cookies. Original absolute expiry and remember choice are preserved.",
				"schema":      map[string]any{"type": "string"},
			}},
		},
	}
	for _, status := range []string{"400", "401", "403", "404", "405", "409", "421", "429", "503"} {
		resp := map[string]any{"description": "No credentials or cookies. A disclosed original command ID is a recovery locator, not authority.", "content": content(errorSchema)}
		if status == "429" || status == "409" {
			resp["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
		}
		responses[status] = resp
	}
	cookie, _ := c.Cookie.DeletionAttributes()
	definition, _ := json.Marshal(map[string]any{
		"operationId": refreshOperation,
		"description": "Cookie-only authoritative refresh with exact origin and the current session-bound CSRF header. No bearer fallback, alternate request identity, read-cache authority, automatic retry or renewal of authentication time.",
		"security":    []any{map[string]any{"RefreshSessionCookie": []string{}}},
		"parameters": []any{
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "maxLength": 2048}},
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
		},
		"requestBody": map[string]any{"required": true, "content": content(object([]string{"expectedVersion"}, map[string]any{"expectedVersion": version}))},
		"responses":   responses,
	})
	scheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": cookie.Name})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: "RefreshSessionCookie", Definition: scheme}}}
}
