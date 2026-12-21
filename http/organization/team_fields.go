package organizationhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// TeamFieldsService owns original-key typed team creation and replacement.
// Current manager/session/per-field authority, normalization, exact epochs,
// atomic effects and original result recovery remain native-owned. Calls honor
// ctx and concurrent requests; unknown outcomes never authorize redispatch.
type TeamFieldsService interface {
	CreateTeamFields(context.Context, organization.TeamFieldsCreateOperationRequest, string) (organization.StoreResult, error)
	UpdateTeamFields(context.Context, organization.TeamFieldsUpdateOperationRequest, string) (organization.StoreResult, error)
}

// TeamFieldsConfig selects trusted immutable schema identity on existing
// TeamCreate/TeamUpdate routes. It adds no route, read or authority by itself.
// Raw requests keep their independently configured TeamCreator/TeamUpdater.
type TeamFieldsConfig struct {
	Service TeamFieldsService
	Profile organization.TeamFieldsProfile
}

// Format suppresses the runtime owner.
func (TeamFieldsConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.TeamFieldsConfig(redacted)"))
}

// MarshalJSON prevents traversal of runtime custody.
func (TeamFieldsConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText prevents traversal of runtime custody.
func (TeamFieldsConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func decodeTeamFieldsMutation(in *requestInput, body map[string]json.RawMessage, selected *TeamFieldsConfig) error {
	_, versionPresent := body["schemaVersion"]
	_, fieldsPresent := body["fields"]
	if !versionPresent && !fieldsPresent {
		return decodeMutation(in, body)
	}
	if selected == nil || !versionPresent || !fieldsPresent || !teamCRUDKeyed(in.op) {
		return identityhttp.ErrInvalidInput
	}
	var version uint32
	var fields []map[string]json.RawMessage
	if json.Unmarshal(body["schemaVersion"], &version) != nil || version != selected.Profile.SchemaVersion || string(body["fields"]) == "null" || json.Unmarshal(body["fields"], &fields) != nil || len(fields) > 16 {
		return identityhttp.ErrInvalidInput
	}
	input := organization.TeamFieldsInput{Profile: selected.Profile}
	for _, raw := range fields {
		field, err := decodeOrganizationField(raw)
		if err != nil {
			return err
		}
		input.Values = append(input.Values, field)
	}
	// Team's exact public named-scalar accounting includes its own headers.
	// A JSON-body bound or the sibling organization's namespace is not that budget.
	if _, err := input.FeatureFields(); err != nil {
		return identityhttp.ErrInvalidInput
	}
	delete(body, "schemaVersion")
	delete(body, "fields")
	if err := decodeMutation(in, body); err != nil {
		return err
	}
	in.teamFields = &input
	return nil
}

func (in *requestInput) createTeamFields() organization.TeamFieldsCreateOperationRequest {
	return organization.TeamFieldsCreateOperationRequest{CreateTeamOperationRequest: in.createTeam(), SchemaVersion: in.teamFields.Profile.SchemaVersion, Fields: in.teamFields.Values}
}

func (in *requestInput) updateTeamFields() organization.TeamFieldsUpdateOperationRequest {
	return organization.TeamFieldsUpdateOperationRequest{UpdateTeamOperationRequest: in.updateTeam(), SchemaVersion: in.teamFields.Profile.SchemaVersion, Fields: in.teamFields.Values}
}

func teamFieldsWireDefinition(definition map[string]any, op organization.Operation, profile organization.TeamFieldsProfile) {
	if !teamCRUDKeyed(op) {
		return
	}
	request := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	base := request["schema"].(map[string]any)
	properties := maps.Clone(base["properties"].(map[string]any))
	properties["schemaVersion"] = map[string]any{"type": "integer", "const": profile.SchemaVersion}
	properties["fields"] = ordinaryFieldsWireSchema()
	required := append(append([]string(nil), base["required"].([]string)...), "schemaVersion", "fields")
	typed := map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	request["schema"] = map[string]any{"oneOf": []any{base, typed}}
	definition["description"] = definition["description"].(string) + " Explicitly selected typed team fields use the native original-key owner and its immutable schema, per-field policy and redaction. At most 16 string/bool/int64 scalars; names and strings are bounded in UTF-8 bytes and the complete named-scalar command envelope including team schema headers is at most 8192 bytes. Omitted update fields survive; defaults are create-only. Field-only changes are allowed; true no-op conflicts. Raw requests remain unchanged. No caller schema identity, fingerprint or authority override. Typed reads remain a separate native/Reference toolkit, not an HTTP route or list projection."
}

// The organization and team profiles share this closed scalar wire vocabulary.
// Each command still validates its own complete resource-specific envelope.
func ordinaryFieldsWireSchema() map[string]any {
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	field := func(kind string, value any) any {
		return object([]string{"name", "kind", "value"}, map[string]any{"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 64}, "kind": map[string]any{"type": "string", "const": kind}, "value": value})
	}
	return map[string]any{"type": "array", "maxItems": 16, "items": map[string]any{"oneOf": []any{
		field("string", map[string]any{"type": "string", "maxLength": 4096, "pattern": "^[^\\u0000]*$"}),
		field("bool", map[string]any{"type": "boolean"}),
		field("int64", map[string]any{"type": "string", "pattern": "^(0|-?[1-9][0-9]{0,18})$", "description": "Canonical decimal signed 64-bit integer; overflow is rejected."}),
	}}}
}
