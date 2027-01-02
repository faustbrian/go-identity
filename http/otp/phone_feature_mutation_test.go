package otphttp_test

import (
	"encoding/json"
	"strings"
	"testing"

	otphttp "github.com/faustbrian/go-identity/http/otp"
)

func TestPhoneSigninWireDescribesEachArmExactly(t *testing.T) {
	f := phoneFeatureLocalizationSetup(t)
	feature, err := otphttp.NewPhoneSigninFeature(f.send, f.signin, f.recovery)
	if err != nil {
		t.Fatal(err)
	}
	prefixes := map[string]string{
		"identity.phone.signin":         "Existing verified-phone SMS-code signin, never password or email fallback.",
		"identity.phone.signin.recover": "Code-free original phone SMS signin history, not authentication.",
	}
	seen := 0
	for _, op := range feature.Operations() {
		prefix, ok := prefixes[op.Record.OperationID]
		if !ok {
			continue
		}
		var definition struct {
			Description string `json:"description"`
		}
		if op.Wire == nil || json.Unmarshal(op.Wire.Definition, &definition) != nil || !strings.HasPrefix(definition.Description, prefix) {
			t.Fatal("a phone signin wire misdescribes its arm", op.Record.OperationID, definition.Description)
		}
		seen++
	}
	if seen != 2 {
		t.Fatal("the phone feature did not select its signin and recovery wires", seen)
	}
}
