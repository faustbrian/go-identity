package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func accountSetRebindWire(ordinaryCookie string) *identityhttp.WireOperation {
	locator := map[string]any{"type": "string", "pattern": "^[!-~]{1,128}$"}
	content := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}}}
	}
	request := content([]string{"sessionID"}, map[string]any{"sessionID": locator})
	result := content([]string{"containerID", "sessionID", "setVersion", "cookieSlot"}, map[string]any{
		"containerID": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}, "sessionID": locator,
		"setVersion": map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)},
		"cookieSlot": map[string]any{"type": "integer", "minimum": 1, "maximum": 8},
	})
	failure := content([]string{"error"}, map[string]any{"error": map[string]any{"type": "string"}})
	responses := map[string]any{"200": map[string]any{
		"description": "The original bearer is restored to the same immutable slot without issuing or renewing a session.", "content": result,
		"headers": map[string]any{"Set-Cookie": map[string]any{"description": "One original host-only slot cookie; Secure, HttpOnly and SameSite=Strict.", "schema": map[string]any{"type": "string"}}},
	}}
	for _, status := range []string{"400", "403", "404", "405", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted outcome without metadata or cookie delivery.", "content": failure}
	}
	originFailure := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"] = map[string]any{"application/json": failure["application/json"], "text/plain": originFailure}
	responses["408"] = map[string]any{"description": "Cancellation during shared origin admission.", "content": map[string]any{"text/plain": originFailure}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	const container, original = "RebindAccountSetContainerCookie", "RebindOriginalSessionCookie"
	definition, _ := json.Marshal(map[string]any{"operationId": accountSetRebindOperation,
		"description": "Restore one original slot using fresh possession. Request keys, receipts and the currently selected slot supply no recovery authority.",
		"parameters": []any{
			map[string]any{"name": "Origin", "in": "header", "required": true, "schema": map[string]any{"type": "string", "maxLength": 2048}},
			map[string]any{"name": "X-CSRF-Token", "in": "header", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
		},
		"security":    []any{map[string]any{container: []string{}, original: []string{}}},
		"requestBody": map[string]any{"required": true, "content": request}, "responses": responses,
	})
	markerScheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": accountSetBrowserCookieName})
	ordinaryScheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": ordinaryCookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: container, Definition: markerScheme}, {Name: original, Definition: ordinaryScheme}}}
}
