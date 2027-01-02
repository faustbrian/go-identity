package otphttp_test

import (
	"encoding/json"
	"slices"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	otphttp "github.com/faustbrian/go-identity/http/otp"
)

type emailWireSchema struct {
	Required   []string                   `json:"required"`
	Properties map[string]json.RawMessage `json:"properties"`
	OneOf      []emailWireSchema          `json:"oneOf"`
}

type emailWireDefinition struct {
	OperationID string `json:"operationId"`
	Responses   map[string]struct {
		Content map[string]struct {
			Schema emailWireSchema `json:"schema"`
		} `json:"content"`
	} `json:"responses"`
}

type otphttpOperation struct {
	id         string
	definition emailWireDefinition
}

func wireOps(t *testing.T, ops []identityhttp.OperationDescriptor) []otphttpOperation {
	t.Helper()
	out := make([]otphttpOperation, 0, len(ops))
	for _, op := range ops {
		var definition emailWireDefinition
		if op.Wire == nil || json.Unmarshal(op.Wire.Definition, &definition) != nil || definition.OperationID != op.Record.OperationID {
			t.Fatal("email OTP wire is not its operation's definition", op.Record.OperationID)
		}
		out = append(out, otphttpOperation{op.Record.OperationID, definition})
	}
	return out
}

func TestEmailOTPWireBindsEachArmExactly(t *testing.T) {
	h := newEmailOTPHarness(t)
	verification, err := otphttp.NewEmailVerificationFeature(h.verification)
	if err != nil {
		t.Fatal(err)
	}
	change, err := otphttp.NewEmailChangeFeature(h.change)
	if err != nil {
		t.Fatal(err)
	}
	modes := map[string]int{
		"identity.otp.send": 0, "identity.otp.email-verify": 1, "identity.otp.email-verify.recover": 2,
		"identity.otp.email-change-request": 0, "identity.otp.email-change-confirm": 1, "identity.otp.email-change-confirm.recover": 2,
	}
	seen := 0
	for _, f := range []struct {
		completed string
		ops       []otphttpOperation
	}{{"verified", wireOps(t, verification.Operations())}, {"changed", wireOps(t, change.Operations())}} {
		for _, op := range f.ops {
			mode, ok := modes[op.id]
			if !ok {
				t.Fatal("unexpected email OTP operation", op.id)
			}
			seen++
			status := "200"
			if mode == 0 {
				status = "202"
			}
			success := op.definition.Responses[status].Content["application/json"].Schema
			const0 := func(field string) string { return string(success.Properties[field]) }
			wantAccepted, wantCompleted := `{"const":false}`, `{"const":false}`
			if mode == 0 {
				wantAccepted = `{"const":true}`
			}
			if mode == 1 {
				wantCompleted = `{"const":true}`
			}
			if const0("accepted") != wantAccepted || const0(f.completed) != wantCompleted {
				t.Fatal("success schema misstates acceptance or completion", op.id, const0("accepted"), const0(f.completed))
			}
			if slices.Contains(success.Required, "recovery") != (mode != 0) || (success.Properties["recovery"] != nil) != (mode != 0) {
				t.Fatal("success schema misstates recovery", op.id)
			}
			wantAddressID, wantAddressVersion := "", ""
			if mode == 1 {
				wantAddressID, wantAddressVersion = `{"maxLength":128,"minLength":1,"type":"string"}`, `{"maximum":18446744073709551615,"minimum":1,"type":"integer"}`
			}
			if slices.Contains(success.Required, "addressID") != (mode == 1) || const0("addressID") != wantAddressID || const0("addressVersion") != wantAddressVersion {
				t.Fatal("success schema misstates the address", op.id, const0("addressID"), const0("addressVersion"))
			}
			outcome := const0("commitOutcome")
			if (mode == 2) != (outcome == `{"enum":["committed","not_committed"],"type":"string"}`) || (mode != 2) != (outcome == `{"const":"committed"}`) {
				t.Fatal("success schema misstates the outcome", op.id, outcome)
			}
			failure := op.definition.Responses["400"].Content["application/json"].Schema
			if len(failure.OneOf) != 2 {
				t.Fatal("failure schema lost its variants", op.id)
			}
			if (failure.OneOf[1].Properties["recovery"] != nil) != (mode != 0) {
				t.Fatal("failure schema misstates recovery", op.id)
			}
		}
	}
	if seen != 6 {
		t.Fatal("email OTP features did not select six operations", seen)
	}
}
