package organizationhttp

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strconv"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

// OrganizationFieldsService is the selected original-key native owner. It
// authenticates, applies the declared per-field policy, and retains original
// command custody and atomic effects. Reads return only current output-permitted
// and redacted values. Calls honor ctx and support concurrent requests.
type OrganizationFieldsService interface {
	CreateFields(context.Context, organization.OrganizationFieldsCreateOperationRequest, string) (organization.StoreResult, error)
	UpdateFields(context.Context, organization.OrganizationFieldsUpdateOperationRequest, string) (organization.StoreResult, error)
	GetOrganizationFields(context.Context, organization.ReadRequest) (organization.OrganizationFieldsView, error)
}

// OrganizationFieldsConfig explicitly selects the same immutable structural
// profile as the native owner. Profile comes from trusted schema configuration,
// not the request. Selection adds no routes or authority by itself.
type OrganizationFieldsConfig struct {
	Service OrganizationFieldsService
	Profile organization.OrganizationFieldsProfile
}

// Format suppresses the runtime owner.
func (OrganizationFieldsConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.OrganizationFieldsConfig(redacted)"))
}

// MarshalJSON prevents traversal of runtime custody.
func (OrganizationFieldsConfig) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

// MarshalText prevents traversal of runtime custody.
func (OrganizationFieldsConfig) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func decodeOrganizationFieldsMutation(in *requestInput, body map[string]json.RawMessage, selected *OrganizationFieldsConfig) error {
	_, versionPresent := body["schemaVersion"]
	_, fieldsPresent := body["fields"]
	if !versionPresent && !fieldsPresent {
		return decodeMutation(in, body)
	}
	if selected == nil || !versionPresent || !fieldsPresent || in.op != organization.Create && in.op != organization.Update {
		return identityhttp.ErrInvalidInput
	}
	var version uint32
	var fields []map[string]json.RawMessage
	if json.Unmarshal(body["schemaVersion"], &version) != nil || version != selected.Profile.SchemaVersion || string(body["fields"]) == "null" || json.Unmarshal(body["fields"], &fields) != nil || len(fields) > 16 {
		return identityhttp.ErrInvalidInput
	}
	input := organization.OrganizationFieldsInput{Profile: selected.Profile}
	for _, raw := range fields {
		field, err := decodeOrganizationField(raw)
		if err != nil {
			return err
		}
		input.Values = append(input.Values, field)
	}
	// Reuse the public selected command's exact named-scalar envelope, including
	// its schema header. A JSON byte limit is not that command accounting.
	if _, err := input.FeatureFields(); err != nil {
		return identityhttp.ErrInvalidInput
	}
	delete(body, "schemaVersion")
	delete(body, "fields")
	if err := decodeMutation(in, body); err != nil {
		return err
	}
	in.organizationFields = &input
	return nil
}

func decodeOrganizationField(raw map[string]json.RawMessage) (identity.AttributeUpdate, error) {
	var field identity.AttributeUpdate
	var kind identity.AttributeKind
	if len(raw) != 3 || string(raw["name"]) == "null" || json.Unmarshal(raw["name"], &field.Name) != nil || json.Unmarshal(raw["kind"], &kind) != nil || string(raw["value"]) == "null" {
		return field, identityhttp.ErrInvalidInput
	}
	value := identity.AttributeValue{Kind: kind, Scalar: identity.AttributeScalar{Kind: kind}}
	var err error
	switch kind {
	case identity.AttributeString:
		err = json.Unmarshal(raw["value"], &value.Scalar.String)
	case identity.AttributeBool:
		err = json.Unmarshal(raw["value"], &value.Scalar.Bool)
	case identity.AttributeInt64:
		var decimal string
		if json.Unmarshal(raw["value"], &decimal) != nil {
			return field, identityhttp.ErrInvalidInput
		}
		value.Scalar.Int64, err = strconv.ParseInt(decimal, 10, 64)
		if err == nil && strconv.FormatInt(value.Scalar.Int64, 10) != decimal {
			return field, identityhttp.ErrInvalidInput
		}
	default:
		return field, identityhttp.ErrInvalidInput
	}
	if err != nil {
		return field, identityhttp.ErrInvalidInput
	}
	field.Value = value
	return field, nil
}

func decodeOrganizationFieldsView(in *requestInput, query url.Values, selected *OrganizationFieldsConfig) error {
	view, present := query["view"]
	if !present {
		return nil
	}
	if selected == nil || len(view) != 1 || view[0] != "fields" {
		return identityhttp.ErrInvalidInput
	}
	in.organizationFieldsView = true
	delete(query, "view")
	return nil
}

func (in *requestInput) createFields() organization.OrganizationFieldsCreateOperationRequest {
	return organization.OrganizationFieldsCreateOperationRequest{CreateOperationRequest: in.create(), SchemaVersion: in.organizationFields.Profile.SchemaVersion, Fields: in.organizationFields.Values}
}

func (in *requestInput) updateFields() organization.OrganizationFieldsUpdateOperationRequest {
	return organization.OrganizationFieldsUpdateOperationRequest{UpdateOperationRequest: in.update(), SchemaVersion: in.organizationFields.Profile.SchemaVersion, Fields: in.organizationFields.Values}
}

func (in *requestInput) commandDescriptor() identity.FeatureOperation {
	input := organization.CommandInput{Operation: in.op}
	if in.organizationFields != nil {
		input.OrganizationFields = *in.organizationFields
	}
	return input.Descriptor()
}

// OrganizationFieldView emits only the active scalar arm. As in the session
// profile wire, int64 is a canonical decimal string to preserve all 64 bits.
type OrganizationFieldView struct {
	Name  string                 `json:"name"`
	Kind  identity.AttributeKind `json:"kind"`
	Value json.RawMessage        `json:"value"`
}

// Format suppresses organization metadata in diagnostics.
func (OrganizationFieldView) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.OrganizationFieldView(redacted)"))
}

// OrganizationFieldsSchemaView identifies a stored selected structural schema,
// never a permission grant. Null schema means legacy absence, not defaults.
type OrganizationFieldsSchemaView struct {
	ID      string `json:"id"`
	Version uint32 `json:"version"`
}

// OrganizationFieldsResponse is the separate view=fields projection. It does
// not fabricate or stitch a membership from another read.
type OrganizationFieldsResponse struct {
	Organization OrganizationView              `json:"organization"`
	Schema       *OrganizationFieldsSchemaView `json:"schema"`
	Fields       []OrganizationFieldView       `json:"fields"`
}

// Format suppresses organization metadata in diagnostics.
func (OrganizationFieldsResponse) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("organizationhttp.OrganizationFieldsResponse(redacted)"))
}

func organizationFieldsResponse(in *requestInput, selected *OrganizationFieldsConfig, view organization.OrganizationFieldsView) (OrganizationFieldsResponse, error) {
	org := view.Organization
	if org.TenantID != in.auth.TenantID || org.ID != in.org {
		return OrganizationFieldsResponse{}, identityhttp.ErrUnavailable
	}
	if !org.Active || org.Version == 0 || len(org.Name) == 0 || len(org.Name) > 256 || !utf8.ValidString(org.Name) || !validSlugCandidate(org.Slug) {
		return OrganizationFieldsResponse{}, identityhttp.ErrUnavailable
	}
	if view.Profile != selected.Profile && view.Profile != (organization.OrganizationFieldsProfile{}) {
		return OrganizationFieldsResponse{}, identityhttp.ErrUnavailable
	}
	if _, err := (organization.OrganizationFieldsInput{Profile: view.Profile, Values: view.Fields}).FeatureFields(); err != nil {
		return OrganizationFieldsResponse{}, identityhttp.ErrUnavailable
	}
	out := OrganizationFieldsResponse{Organization: OrganizationView{ID: org.ID, Name: org.Name, Slug: org.Slug, Version: org.Version}, Fields: make([]OrganizationFieldView, 0, len(view.Fields))}
	if view.Profile != (organization.OrganizationFieldsProfile{}) {
		out.Schema = &OrganizationFieldsSchemaView{ID: view.Profile.SchemaID, Version: view.Profile.SchemaVersion}
	}
	for _, field := range view.Fields {
		var scalar any
		switch field.Value.Kind {
		case identity.AttributeString:
			scalar = field.Value.Scalar.String
		case identity.AttributeBool:
			scalar = field.Value.Scalar.Bool
		case identity.AttributeInt64:
			scalar = strconv.FormatInt(field.Value.Scalar.Int64, 10)
		default:
			return OrganizationFieldsResponse{}, identityhttp.ErrUnavailable
		}
		value, err := json.Marshal(scalar)
		if err != nil {
			return OrganizationFieldsResponse{}, identityhttp.ErrUnavailable
		}
		out.Fields = append(out.Fields, OrganizationFieldView{Name: field.Name, Kind: field.Value.Kind, Value: value})
	}
	return out, nil
}

func serveOrganizationFieldsView(w http.ResponseWriter, r *http.Request, c Config, in *requestInput) {
	view, err := c.OrganizationFields.Service.GetOrganizationFields(r.Context(), in.read())
	if err != nil {
		status, code := domainFailure(err)
		reject(w, r, requestFailure{status: status, code: code})
		return
	}
	if r.Context().Err() != nil || in.observed.ValidateAt(c.Now()) != nil {
		reject(w, r, identityhttp.ErrUnavailable)
		return
	}
	out, err := organizationFieldsResponse(in, c.OrganizationFields, view)
	if err != nil {
		reject(w, r, err)
		return
	}
	writeJSON(w, 200, out)
}

func organizationFieldsWireDefinition(definition map[string]any, op organization.Operation, profile organization.OrganizationFieldsProfile) {
	if op != organization.Create && op != organization.Update && op != organization.Get {
		return
	}
	object := func(required []string, properties map[string]any) map[string]any {
		return map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": properties}
	}
	field := func(kind string, value any) any {
		return object([]string{"name", "kind", "value"}, map[string]any{"name": map[string]any{"type": "string", "minLength": 1, "maxLength": 64}, "kind": map[string]any{"type": "string", "const": kind}, "value": value})
	}
	fields := map[string]any{"type": "array", "maxItems": 16, "items": map[string]any{"oneOf": []any{
		field("string", map[string]any{"type": "string", "maxLength": 4096, "pattern": "^[^\\u0000]*$"}),
		field("bool", map[string]any{"type": "boolean"}),
		field("int64", map[string]any{"type": "string", "pattern": "^(0|-?[1-9][0-9]{0,18})$", "description": "Canonical decimal signed 64-bit integer; overflow is rejected."}),
	}}}
	definition["description"] = definition["description"].(string) + " Explicitly selected typed organization fields use the native original-key owner and its immutable schema, per-field policy and redaction. At most 16 string/bool/int64 scalars; names and strings are bounded in UTF-8 bytes and the complete named-scalar command envelope including schema headers is at most 8192 bytes. Omitted update fields survive; defaults are create-only. Field-only changes are allowed; true no-op conflicts. Raw requests remain unchanged. No caller schema identity, fingerprint or authority override. "
	if op == organization.Get {
		definition["parameters"] = append(definition["parameters"].([]any), map[string]any{"name": "view", "in": "query", "required": false, "schema": map[string]any{"type": "string", "const": "fields"}, "description": "Omission retains the original membership-bearing view. fields selects a separate current redacted typed projection without a membership read."})
		response := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
		base := response["schema"]
		schema := object([]string{"id", "version"}, map[string]any{"id": map[string]any{"type": "string", "const": profile.SchemaID}, "version": map[string]any{"type": "integer", "const": profile.SchemaVersion}})
		org := base.(map[string]any)["properties"].(map[string]any)["organization"]
		typed := object([]string{"organization", "schema", "fields"}, map[string]any{"organization": org, "schema": schema, "fields": fields})
		absent := object([]string{"organization", "schema", "fields"}, map[string]any{"organization": org, "schema": map[string]any{"type": "null"}, "fields": map[string]any{"type": "array", "maxItems": 0}})
		response["schema"] = map[string]any{"oneOf": []any{base, typed, absent}}
		return
	}
	request := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)
	base := request["schema"].(map[string]any)
	properties := maps.Clone(base["properties"].(map[string]any))
	properties["schemaVersion"], properties["fields"] = map[string]any{"type": "integer", "const": profile.SchemaVersion}, fields
	required := append(append([]string(nil), base["required"].([]string)...), "schemaVersion", "fields")
	request["schema"] = map[string]any{"oneOf": []any{base, object(required, properties)}}
}
