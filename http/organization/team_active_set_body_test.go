package organizationhttp

import (
	"crypto/tls"
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
)

func decodeTeamActiveSelectionTestBody(t *testing.T, body string) (organization.ID, error) {
	t.Helper()
	decoder, err := identityhttp.NewRequestDecoder(identityhttp.Limits{
		MaximumHeaderBytes: 8192, MaximumURLBytes: 2048,
		MaximumBodyBytes: 4096, MaximumDecodedBytes: 2048,
		MaximumFields: 8, MaximumDepth: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest("POST", "/v1/organization/team/active-set", strings.NewReader(body))
	request.Host, request.TLS = "tenant.example", &tls.ConnectionState{}
	request.Header.Set("Content-Type", "application/json")
	fields, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, request)
	if err != nil {
		return "", err
	}
	return decodeTeamActiveSelection(fields)
}

func TestTeamActiveSelectionBodySelectsOrExplicitlyClears(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       organization.ID
	}{
		{"select", `{"teamID":"AAAAAAAAAAAAAAAAAAAAAQ"}`, "AAAAAAAAAAAAAAAAAAAAAQ"},
		{"canonical URL alphabet", `{"teamID":"_____________________w"}`, "_____________________w"},
		{"explicit clear", `{"teamID":null}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeTeamActiveSelectionTestBody(t, tc.body)
			if err != nil || got != tc.want {
				t.Fatalf("selection = %q, error = %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestTeamActiveSelectionBodyRejectsInvalidSelection(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"missing", `{}`},
		{"wrong field", `{"TeamID":"AAAAAAAAAAAAAAAAAAAAAQ"}`},
		{"extra", `{"teamID":"AAAAAAAAAAAAAAAAAAAAAQ","label":"Engineering"}`},
		{"number", `{"teamID":1}`},
		{"boolean", `{"teamID":false}`},
		{"object", `{"teamID":{}}`},
		{"array", `{"teamID":[]}`},
		{"empty", `{"teamID":""}`},
		{"short", `{"teamID":"team-a"}`},
		{"zero", `{"teamID":"AAAAAAAAAAAAAAAAAAAAAA"}`},
		{"noncanonical tail", `{"teamID":"AAAAAAAAAAAAAAAAAAAAAR"}`},
		{"padded", `{"teamID":"AAAAAAAAAAAAAAAAAAAAAQ=="}`},
		{"standard base64 alphabet", `{"teamID":"/////////////////////w"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeTeamActiveSelectionTestBody(t, tc.body)
			if err == nil || got != "" {
				t.Fatalf("selection = %q, error = %v; want empty selection and invalid input", got, err)
			}
		})
	}
	for _, field := range []string{"tenantID", "sessionID", "organizationID", "idempotencyKey"} {
		t.Run("extra "+field, func(t *testing.T) {
			body := `{"teamID":null,"` + field + `":"caller-value"}`
			got, err := decodeTeamActiveSelectionTestBody(t, body)
			if err == nil || got != "" {
				t.Fatalf("selection = %q, error = %v; want empty selection and invalid input", got, err)
			}
		})
	}
}

func TestTeamActiveSelectionFieldsDescribeRequiredNullableCanonicalID(t *testing.T) {
	required, fields := teamActiveSelectionFields()
	wantFields := map[string]any{
		"teamID": map[string]any{"anyOf": []any{
			map[string]any{
				"type": "string", "minLength": 22, "maxLength": 22,
				"pattern": "^[A-Za-z0-9_-]{21}[AQgw]$",
				"not":     map[string]any{"const": "AAAAAAAAAAAAAAAAAAAAAA"},
			},
			map[string]any{"type": "null"},
		}},
	}
	if !reflect.DeepEqual(required, []string{"teamID"}) || !reflect.DeepEqual(fields, wantFields) {
		t.Fatalf("request fields = %v, %v; want required nullable canonical teamID", required, fields)
	}
}
