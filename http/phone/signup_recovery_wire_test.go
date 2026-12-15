package phonehttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	jsonschema "github.com/faustbrian/go-json-schema/v2"
)

func TestSignupRecoveryWireDescribesEmittedOriginDenialWithoutWideningEnrollment(t *testing.T) {
	for _, combined := range []bool{false, true} {
		t.Run(map[bool]string{false: "signup-only", true: "combined"}[combined], func(t *testing.T) {
			f, request, _ := signupRecoverySelectionFixture(t)
			var enrollment *VerificationConfig
			if combined {
				c, _, _ := signupFeatureEnrollmentFixture(t, f)
				enrollment = &c
			}
			handler, document := documentedSignupFeature(t, f.config, enrollment)
			request.Header.Set("Origin", "https://foreign.example")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			var denied signupVerifyResponse
			if err := json.Unmarshal(response.Body.Bytes(), &denied); err != nil || response.Code != http.StatusForbidden || denied.Error != "origin_denied" || response.Header().Get("Content-Type") != "application/json" {
				t.Fatal("selected signup recovery did not emit its actual JSON Origin denial")
			}
			var wire struct {
				Paths map[string]map[string]struct {
					Responses map[string]struct {
						Content map[string]struct {
							Schema json.RawMessage `json:"schema"`
						} `json:"content"`
					} `json:"responses"`
				} `json:"paths"`
			}
			if err := json.Unmarshal(document, &wire); err != nil {
				t.Fatal(err)
			}
			definition := wire.Paths["/v1/phone/verify/recover"]["post"].Responses["403"].Content["application/json"].Schema
			compiler, err := jsonschema.NewCompiler()
			if err != nil {
				t.Fatal(err)
			}
			schema, err := compiler.Compile(t.Context(), definition)
			if err != nil {
				t.Fatal(err)
			}
			result, err := schema.Validate(t.Context(), response.Body.Bytes())
			if err != nil || !result.Valid {
				t.Fatalf("documented selected recovery rejected the emitted Origin denial: %v", err)
			}
			denied.Error = "unregistered_error"
			unknown, err := json.Marshal(denied)
			if err != nil {
				t.Fatal(err)
			}
			result, err = schema.Validate(t.Context(), unknown)
			if err != nil || result.Valid {
				t.Fatal("selected recovery error schema was widened beyond registered errors")
			}
			if combined {
				var selected struct {
					AnyOf []json.RawMessage `json:"anyOf"`
				}
				if err := json.Unmarshal(definition, &selected); err != nil || len(selected.AnyOf) != 2 {
					t.Fatal("combined recovery lost its separate incumbent JSON alternative")
				}
				incumbent := verificationDefinition(2, "identity.phone.verify.recover")["responses"].(map[string]any)["403"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
				expected, err := json.Marshal(incumbent)
				if err != nil {
					t.Fatal(err)
				}
				var actualSchema, expectedSchema any
				if json.Unmarshal(selected.AnyOf[1], &actualSchema) != nil || json.Unmarshal(expected, &expectedSchema) != nil || !reflect.DeepEqual(actualSchema, expectedSchema) {
					t.Fatal("signup Origin denial changed the incumbent recovery JSON contract")
				}
			}
		})
	}
}
