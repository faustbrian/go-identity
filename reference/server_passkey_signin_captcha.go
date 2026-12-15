package reference

import (
	"encoding/json"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// The published raw CAPTCHA transport adds only one write-only input. Retain
// the leaf feature's original mode, response and security contracts rather than
// constructing a second passkey operation catalog in Reference.
func passkeySigninCaptchaWire(original *identityhttp.WireOperation) (*identityhttp.WireOperation, error) {
	invalid := identity.InvalidInputError{Field: "reference_http_passkey"}
	if original == nil {
		return nil, invalid
	}
	var operation map[string]json.RawMessage
	if json.Unmarshal(original.Definition, &operation) != nil {
		return nil, invalid
	}
	var body struct {
		Required bool `json:"required"`
		Content  map[string]struct {
			Schema json.RawMessage `json:"schema"`
		} `json:"content"`
	}
	if json.Unmarshal(operation["requestBody"], &body) != nil || !body.Required || len(body.Content) != 1 {
		return nil, invalid
	}
	media, present := body.Content["application/json"]
	if !present {
		return nil, invalid
	}
	selected, err := passkeySigninCaptchaRequestSchema(media.Schema)
	if err != nil {
		return nil, err
	}
	media.Schema = selected
	body.Content["application/json"] = media
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, invalid
	}
	operation["requestBody"] = encoded
	encoded, err = json.Marshal(operation)
	if err != nil {
		return nil, invalid
	}
	out := *original
	out.Definition = encoded
	return &out, nil
}

func passkeySigninCaptchaRequestSchema(original json.RawMessage) (json.RawMessage, error) {
	invalid := identity.InvalidInputError{Field: "reference_http_passkey"}
	var schema map[string]json.RawMessage
	if json.Unmarshal(original, &schema) != nil {
		return nil, invalid
	}
	if alternatives, present := schema["oneOf"]; present {
		var variants []json.RawMessage
		if json.Unmarshal(alternatives, &variants) != nil || len(variants) != 2 {
			return nil, invalid
		}
		for i := range variants {
			var err error
			variants[i], err = passkeySigninCaptchaRequestSchema(variants[i])
			if err != nil {
				return nil, err
			}
		}
		encoded, err := json.Marshal(variants)
		if err != nil {
			return nil, invalid
		}
		schema["oneOf"] = encoded
	} else {
		var properties map[string]json.RawMessage
		var required []string
		if json.Unmarshal(schema["properties"], &properties) != nil || properties == nil || json.Unmarshal(schema["required"], &required) != nil {
			return nil, invalid
		}
		if _, present := properties["captchaToken"]; present {
			return nil, invalid
		}
		properties["captchaToken"] = json.RawMessage(`{"type":"string","minLength":1,"maxLength":8192,"writeOnly":true,"description":"Opaque unnormalized provider response, at most 8192 UTF-8 bytes."}`)
		required = append(required, "captchaToken")
		encoded, err := json.Marshal(properties)
		if err != nil {
			return nil, invalid
		}
		schema["properties"] = encoded
		encoded, err = json.Marshal(required)
		if err != nil {
			return nil, invalid
		}
		schema["required"] = encoded
	}
	encoded, err := json.Marshal(schema)
	if err != nil {
		return nil, invalid
	}
	return encoded, nil
}
