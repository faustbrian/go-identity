package ssohttp

import (
	"encoding/json"
	"math"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestEnforcementUpdateWireMatchesHTTPAndCanonicalProfiles(t *testing.T) {
	c, _, _, request := enforcementUpdateFixture(t, "required")
	feature, err := NewEnforcementUpdateFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	operations := feature.Operations()
	if len(operations) != 1 {
		t.Fatal("selected unrelated enforcement operation")
	}
	op := operations[0]
	if op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.admin" || op.Route.Path != enforcementUpdatePath {
		t.Fatal("lost canonical keyed administrative contract")
	}
	h, document := enforcementUpdateRouter(t, c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request(enforcementRequiredBody))
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var definition, output, doc map[string]any
	if json.Unmarshal(op.Wire.Definition, &definition) != nil || json.Unmarshal(w.Body.Bytes(), &output) != nil || json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid wire or response")
	}
	if !strings.Contains(string(document.JSON()), `"operationId":"identity.sso.enforcement.update"`) {
		t.Fatal("missing selected documented wire")
	}
	body := definition["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	properties := body["properties"].(map[string]any)
	fields := []any{"organizationID", "expectedVersion", "mode", "verifiedDomains", "recoveryExclusions"}
	if body["additionalProperties"] != false || !slices.Equal(body["required"].([]any), fields) || len(properties) != len(fields) ||
		!slices.Equal(properties["mode"].(map[string]any)["enum"].([]any), []any{"required", "disabled"}) {
		t.Fatal("open or mistagged v1 request")
	}
	domains := properties["verifiedDomains"].(map[string]any)
	exclusions := properties["recoveryExclusions"].(map[string]any)
	if domains["minItems"] != float64(1) || domains["maxItems"] != float64(128) || domains["uniqueItems"] != true || exclusions["maxItems"] != float64(32) ||
		exclusions["items"].(map[string]any)["additionalProperties"] != false {
		t.Fatal("v1 domain and exclusion bounds are not documented")
	}
	if _, command := properties["commandID"]; command {
		t.Fatal("the browser wire accepts a caller command ID")
	}
	parameters := definition["parameters"].([]any)
	if len(parameters) != 1 || parameters[0].(map[string]any)["name"] != "Idempotency-Key" || parameters[0].(map[string]any)["required"] != true {
		t.Fatal("missing exact mandatory request key")
	}
	success := definition["responses"].(map[string]any)["200"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if success["additionalProperties"] != false || len(output) != len(success["properties"].(map[string]any)) {
		t.Fatal("safe response does not match closed projection")
	}
	for _, name := range success["required"].([]any) {
		if output[name.(string)] == nil {
			t.Fatal("missing documented output", name)
		}
	}
	completion := output["completion"].(map[string]any)
	if len(completion) != 2 || completion["outcome"] != "committed" {
		t.Fatal("lost bounded committed completion")
	}
}

func TestEnforcementUpdatePreservesNativeRecoveryRevisionRoom(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"activation leaves disable revision", strings.Replace(enforcementRequiredBody, `"expectedVersion":3`, `"expectedVersion":18446744073709551613`, 1), true},
		{"activation cannot exhaust disable revision", strings.Replace(enforcementRequiredBody, `"expectedVersion":3`, `"expectedVersion":18446744073709551614`, 1), false},
		{"deactivation last revision", strings.Replace(enforcementDisabledBody, `"expectedVersion":3`, `"expectedVersion":18446744073709551614`, 1), true},
		{"deactivation overflow", strings.Replace(enforcementDisabledBody, `"expectedVersion":3`, `"expectedVersion":18446744073709551615`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]json.RawMessage
			if json.Unmarshal([]byte(tc.body), &body) != nil {
				t.Fatal("invalid fixture")
			}
			_, err := enforcementUpdateDecode(body, identity.IdempotencyKey{}, testTenant)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, error=%v", tc.valid, err)
			}
		})
	}
}

func FuzzEnforcementUpdateWire(f *testing.F) {
	f.Add(enforcementRequiredBody)
	f.Add(enforcementDisabledBody)
	f.Add(`{"organizationID":null,"mode":null,"expectedVersion":0}`)
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 1024 {
			return
		}
		var body map[string]json.RawMessage
		if json.Unmarshal([]byte(input), &body) != nil {
			return
		}
		request, err := enforcementUpdateDecode(body, identity.IdempotencyKey{}, testTenant)
		if err != nil {
			return
		}
		if request.OrganizationID == "" || request.ExpectedVersion == 0 || request.ExpectedVersion == math.MaxUint64 {
			t.Fatal("invalid identity or version accepted")
		}
		if len(body) != 5 || len(request.VerifiedDomains) == 0 || len(request.VerifiedDomains) > 128 || len(request.RecoveryExclusions) > 32 {
			t.Fatal("invalid v1 request shape accepted")
		}
		switch request.Mode.Name() {
		case "required":
			if request.ExpectedVersion >= math.MaxUint64-1 {
				t.Fatal("activation consumed the disable revision")
			}
		case "disabled":
		default:
			t.Fatal("unsupported mode accepted")
		}
	})
}
