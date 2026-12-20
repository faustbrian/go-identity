package sessionhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func profileUpdateWire(cookie string) (*identityhttp.WireOperation, error) {
	wire := profileGetWire(cookie)
	var definition map[string]any
	if json.Unmarshal(wire.Definition, &definition) != nil || definition == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	definition["operationId"] = profileUpdateOperation
	definition["description"] = "Keyed original-password-cookie self-profile update. Original session, tenant, subject, authority and synchronizer are checked on the same durable transaction as the mutation. Empty name/image are omitted. Only input-enabled self fields can change; email, status, roles and credentials are forbidden. Matching replay is historical projected metadata, never login authority. No automatic retry."
	responses := definition["responses"].(map[string]any)
	success := responses["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := success["properties"].(map[string]any)
	version := properties["version"]
	delete(properties, "version")
	properties["invalidationVersion"] = version
	success["required"] = []string{"user", "invalidationVersion"}
	user := properties["user"].(map[string]any)["properties"].(map[string]any)
	additional := user["additionalFields"].(map[string]any)
	inputAdditional := map[string]any{"type": "array", "maxItems": 64, "items": additional["items"]}
	definition["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"expectedVersion"}, "properties": map[string]any{"expectedVersion": version, "name": user["name"], "image": user["image"], "additionalFields": inputAdditional}}}}}
	definition["parameters"] = []any{
		map[string]any{"in": "header", "name": "Origin", "required": true, "schema": map[string]any{"type": "string", "format": "uri"}},
		map[string]any{"in": "header", "name": "X-CSRF-Token", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{43}$"}},
		map[string]any{"in": "header", "name": "Idempotency-Key", "required": true, "schema": map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{21}[AQgw]$", "minLength": 22, "maxLength": 22}},
	}
	failure := func(code string) map[string]any {
		return map[string]any{"description": "No profile data returned; keep the same original command on uncertainty.", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"error"}, "properties": map[string]any{"error": map[string]any{"type": "string", "enum": []string{code}}}}}}}
	}
	responses["409"] = failure("conflict")
	responses["503"] = failure("unavailable")
	responses["503"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)["properties"].(map[string]any)["error"].(map[string]any)["enum"] = []string{"unavailable", "outcome_unknown"}
	encoded, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	wire.Definition = encoded
	return wire, nil
}
