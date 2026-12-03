package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func accountSetEnrollmentWire(ordinaryCookie string) *identityhttp.WireOperation {
	locator := map[string]any{"type": "string", "pattern": "^[!-~]{1,128}$"}
	identifier := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{22}$"}
	synchronizer := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}
	version := map[string]any{"type": "integer", "minimum": 0, "maximum": ^uint64(0)}
	content := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}}}
	}
	parameter := func(name string, required bool, schema map[string]any) map[string]any {
		return map[string]any{"name": name, "in": "header", "required": required, "schema": schema}
	}
	callerSlot := parameter(accountSetCallerSlotHeader, false, map[string]any{"type": "string", "pattern": "^[1-8]$"})
	callerSlot["description"] = "Required for subsequent enrollment and forbidden for the first enrollment. Names the retained original caller slot."
	currentCSRF := parameter(accountSetCurrentCSRFHeader, false, synchronizer)
	currentCSRF["description"] = "Required for subsequent enrollment and forbidden for the first enrollment. Supplies the retained caller's own stored synchronizer."
	params := []any{
		parameter("Origin", true, map[string]any{"type": "string", "maxLength": 2048}),
		parameter("Idempotency-Key", true, map[string]any{"type": "string", "minLength": accountSetRequestKeyMin, "maxLength": accountSetRequestKeyMax}),
		parameter("X-CSRF-Token", true, synchronizer), callerSlot, currentCSRF,
	}
	request := content([]string{"joiningSessionID", "expectedSetVersion"}, map[string]any{
		"joiningSessionID": locator, "expectedSetVersion": map[string]any{"type": "integer", "minimum": 0, "maximum": ^uint64(0) - 1},
	})
	result := content([]string{"commitOutcome", "commandID"}, map[string]any{
		"commitOutcome": map[string]any{"const": "committed"}, "commandID": identifier,
		"containerID": identifier, "sessionID": locator, "setVersion": version, "cookieSlot": map[string]any{"type": "integer", "minimum": 1, "maximum": 8},
	})
	failure := content([]string{"commitOutcome", "error"}, map[string]any{
		"commitOutcome": map[string]any{"type": "string", "enum": []string{"none", "not_committed", "committed", "unknown", "conflict", "in_progress"}},
		"commandID":     identifier, "error": map[string]any{"type": "string"},
	})
	responses := map[string]any{"200": map[string]any{
		"description": "Fresh commit delivers only the joining original in its assigned slot. Same-key retries return the outcome and original command ID without setting any cookie.", "content": result,
		"headers": map[string]any{"Set-Cookie": map[string]any{"description": "Present only on acknowledged fresh delivery. The original host-only slot cookie is Secure, HttpOnly and SameSite=Strict.", "schema": map[string]any{"type": "string"}}},
	}}
	for _, status := range []string{"400", "403", "404", "405", "409", "421", "429", "503"} {
		responses[status] = map[string]any{"description": "Redacted outcome without session or cookie delivery.", "content": failure}
	}
	originFailure := map[string]any{"schema": map[string]any{"type": "string", "const": "identity.http.origin_denied\n"}}
	responses["403"].(map[string]any)["content"] = map[string]any{"application/json": failure["application/json"], "text/plain": originFailure}
	responses["408"] = map[string]any{"description": "Cancellation during shared origin admission.", "content": map[string]any{"text/plain": originFailure}}
	responses["429"].(map[string]any)["headers"] = map[string]any{"Retry-After": map[string]any{"schema": map[string]any{"type": "string", "pattern": "^[0-9]+$"}}}
	const container, joining = "EnrollmentAccountSetContainerCookie", "EnrollmentJoiningSessionCookie"
	definition, _ := json.Marshal(map[string]any{"operationId": accountSetEnrollOperation,
		"description": "Enroll the original ordinary password session into its sealed browser container. Later enrollments also require the original retained slot and its own stored synchronizer.",
		"parameters":  params, "security": []any{map[string]any{container: []string{}, joining: []string{}}},
		"requestBody": map[string]any{"required": true, "content": request}, "responses": responses,
	})
	markerScheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": accountSetBrowserCookieName})
	ordinaryScheme, _ := json.Marshal(map[string]any{"type": "apiKey", "in": "cookie", "name": ordinaryCookie})
	return &identityhttp.WireOperation{Definition: definition, SecuritySchemes: []identityhttp.WireComponent{{Name: container, Definition: markerScheme}, {Name: joining, Definition: ordinaryScheme}}}
}
