package otphttp_test

import (
	"encoding/json"
	"strings"
	"testing"

	otphttp "github.com/faustbrian/go-identity/http/otp"
)

type resetWireDefinition struct {
	OperationID string `json:"operationId"`
	Description string `json:"description"`
	Responses   map[string]struct {
		Content map[string]struct {
			Schema struct {
				OneOf      []map[string]any           `json:"oneOf"`
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"schema"`
		} `json:"content"`
	} `json:"responses"`
}

func TestPasswordResetWireBindsEachArmExactly(t *testing.T) {
	c, _, _ := resetFixture(t)
	feature, err := otphttp.NewPasswordResetFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, op := range feature.Operations() {
		var definition resetWireDefinition
		if op.Wire == nil || json.Unmarshal(op.Wire.Definition, &definition) != nil {
			t.Fatal("reset wire is not JSON", op.Record.OperationID)
		}
		success := definition.Responses["200"].Content["application/json"].Schema
		switch op.Record.OperationID {
		case "identity.otp.password-reset":
			seen++
			if len(success.OneOf) != 0 || string(success.Properties["completed"]) != `{"const":true}` {
				t.Fatal("completion success is not the single committed shape", len(success.OneOf), string(success.Properties["completed"]))
			}
		case "identity.otp.password-reset.recover":
			seen++
			if len(success.OneOf) != 2 || success.Properties != nil {
				t.Fatal("recovery success is not committed or not committed history", len(success.OneOf))
			}
		case "identity.otp.send":
			seen++
			if !strings.HasPrefix(definition.Description, "Selected email/password-reset/sessionless profile only.") {
				t.Fatal("reset send wire lost its profile description", definition.Description)
			}
		default:
			t.Fatal("unexpected reset operation", op.Record.OperationID)
		}
	}
	if seen != 3 {
		t.Fatal("reset feature did not select three operations", seen)
	}
}
