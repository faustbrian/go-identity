package apikeyhttp

import (
	"encoding/json"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func quotaReductionWire(original *identityhttp.WireOperation) (*identityhttp.WireOperation, error) {
	var definition map[string]any
	if original == nil || json.Unmarshal(original.Definition, &definition) != nil || definition == nil {
		return nil, identityhttp.ErrInvalidInput
	}
	definition["description"] = "Opt-in modern uncached USER self-only capacity reduction through the original keyed Update Work. Preserve the current name/permissions; omit metadata and organization selection. Current fresh native owner authority and exact key version are mandatory. Capacity must strictly decrease; original refill amount/interval and immutable configuration ceiling remain. Native allowance is atomically clamped without reset or debit. Exact retry returns the original safe quota snapshot, not fresh allowance. No admin, legacy, organization, quota expansion or cache authority."
	definition["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"keyID", "expectedVersion", "name", "permissions", "quotaCapacity"}, "properties": map[string]any{"keyID": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "expectedVersion": map[string]any{"type": "integer", "minimum": 1}, "name": map[string]any{"type": "string", "minLength": 1, "maxLength": 128}, "permissions": map[string]any{"type": "array", "maxItems": 64, "items": map[string]any{"type": "string"}}, "quotaCapacity": map[string]any{"type": "integer", "minimum": 1, "maximum": 1_000_000}}}}}}
	quota := map[string]any{"type": "object", "additionalProperties": false, "required": []string{"Capacity", "RefillAmount", "RefillInterval", "Remaining", "ObservedAt"}, "properties": map[string]any{
		"Capacity":       map[string]any{"type": "integer", "minimum": 1, "maximum": 1_000_000},
		"RefillAmount":   map[string]any{"type": "integer", "minimum": 1, "maximum": ^uint64(0)},
		"RefillInterval": map[string]any{"type": "integer", "minimum": 1000, "multipleOf": 1000, "description": "Immutable configuration interval in nanoseconds, at microsecond precision."},
		"Remaining":      map[string]any{"type": "integer", "minimum": 0, "maximum": 1_000_000},
		"ObservedAt":     map[string]any{"type": "string", "format": "date-time", "description": "Original UTC primary observation; replay never refills or renews it."},
	}}
	responses, ok := definition["responses"].(map[string]any)
	if !ok {
		return nil, identityhttp.ErrInvalidInput
	}
	for status, value := range responses {
		response, ok := value.(map[string]any)
		if !ok {
			return nil, identityhttp.ErrInvalidInput
		}
		content, ok := response["content"].(map[string]any)
		if !ok {
			return nil, identityhttp.ErrInvalidInput
		}
		media, ok := content["application/json"].(map[string]any)
		if !ok {
			return nil, identityhttp.ErrInvalidInput
		}
		schema, ok := media["schema"].(map[string]any)
		if !ok {
			return nil, identityhttp.ErrInvalidInput
		}
		addQuotaWireResponse(schema, quota)
		if status == "200" {
			schema["required"] = []string{"quota"}
		}
	}
	wire, err := json.Marshal(definition)
	if err != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	out := *original
	out.Definition = wire
	return &out, nil
}

func addQuotaWireResponse(schema map[string]any, quota map[string]any) {
	if fields, ok := schema["properties"].(map[string]any); ok {
		if _, present := fields["committed"]; present {
			fields["quota"] = quota
		}
	}
	for _, kind := range []string{"allOf", "oneOf"} {
		if branches, ok := schema[kind].([]any); ok {
			for _, branch := range branches {
				if shape, ok := branch.(map[string]any); ok {
					addQuotaWireResponse(shape, quota)
				}
			}
		}
	}
}
