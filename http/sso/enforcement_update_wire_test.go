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
	profiles := body["oneOf"].([]any)
	if len(profiles) != 2 {
		t.Fatal("lost distinct native activation/deactivation profiles")
	}
	for i, mode := range []string{"required", "disabled"} {
		profile := profiles[i].(map[string]any)
		properties := profile["properties"].(map[string]any)
		fields := []any{"organizationID", "expectedVersion", "mode", "domain"}
		if mode == "required" {
			fields = []any{"organizationID", "expectedVersion", "mode", "providerID", "domain"}
		}
		if profile["additionalProperties"] != false || !slices.Equal(profile["required"].([]any), fields) || len(properties) != len(fields) || properties["mode"].(map[string]any)["const"] != mode {
			t.Fatal("open or mistagged native profile", mode)
		}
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
			_, err := enforcementUpdateDecode(body, identity.IdempotencyKey{})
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
		request, err := enforcementUpdateDecode(body, identity.IdempotencyKey{})
		if err != nil {
			return
		}
		if request.OrganizationID == "" || request.ExpectedVersion == 0 || request.ExpectedVersion == math.MaxUint64 {
			t.Fatal("invalid identity or version accepted")
		}
		switch request.Mode.Name() {
		case "required":
			if len(body) != 5 || request.ProviderID == "" || request.Domain == "" || request.ExpectedVersion >= math.MaxUint64-1 {
				t.Fatal("invalid activation profile accepted")
			}
		case "disabled":
			if len(body) != 4 || request.ProviderID != "" || request.Domain == "" {
				t.Fatal("invalid deactivation profile accepted")
			}
		default:
			t.Fatal("unsupported mode accepted")
		}
	})
}
