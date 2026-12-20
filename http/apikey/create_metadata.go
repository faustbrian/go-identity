package apikeyhttp

import (
	"encoding/json"

	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
)

func creationMetadataSchema() any {
	value := metadataValueSchema().(map[string]any)
	value["description"] = "Original private organization creation fields: flat UTF-8 strings only, at most16 fields, bounded keys/values and 4096 canonical JSON bytes. Requires organizationID. Omission retains historical creation intent; an explicit empty object binds empty metadata. Never permission or credential authority."
	return value
}

// RequestDecoder has already bounded the complete body and rejected duplicate
// nested keys. Reject JSON null/nonstring fields before native admission.
func decodeCreationMetadata(raw json.RawMessage) (apikey.Metadata, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil || len(fields) > 16 {
		return apikey.Metadata{}, identityhttp.ErrInvalidInput
	}
	values := make(map[string]string, len(fields))
	for name, raw := range fields {
		var value *string
		if json.Unmarshal(raw, &value) != nil || value == nil {
			return apikey.Metadata{}, identityhttp.ErrInvalidInput
		}
		values[name] = *value
	}
	metadata, err := apikey.NewMetadata(values)
	if err != nil {
		return apikey.Metadata{}, identityhttp.ErrInvalidInput
	}
	return metadata, nil
}
