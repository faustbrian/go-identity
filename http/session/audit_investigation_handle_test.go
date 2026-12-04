package sessionhttp_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func TestAuditInvestigationHandleHTTPSProfilesAndFailClosed(t *testing.T) {
	digest := [32]byte{0xab, 0xcd}
	for _, operation := range []string{"search", "list"} {
		for _, tc := range []struct {
			name   string
			id     identity.InvestigationID
			digest [32]byte
			status int
		}{
			{"absent", "", [32]byte{}, 200},
			{"retained", "Investigation-Case_1", digest, 200},
			{"minimum identifier", "!", digest, 200},
			{"maximum identifier", identity.InvestigationID(strings.Repeat("~", 128)), digest, 200},
			{"space", "private investigation", digest, 503},
			{"control", "private\x7f", digest, 503},
			{"Unicode", "private-É", digest, 503},
			{"overlong", identity.InvestigationID(strings.Repeat("a", 129)), digest, 503},
			{"identifier only", "private-investigation", [32]byte{}, 503},
			{"digest only", "", digest, 503},
		} {
			t.Run(operation+"/"+tc.name, func(t *testing.T) {
				if operation == "search" && tc.name == "digest only" {
					// Search already requires its digest without a retained handle.
					tc.status = 200
				}
				var op identityhttp.OperationDescriptor
				var request *http.Request
				var rate *auditListRate
				if operation == "search" {
					n, searchRate, search := auditSearchTransportFixture(t)
					n.change = func(out *sessionhttp.AuditSearchResult) {
						out.InvestigationID = tc.id
						out.QueryDigest = tc.digest
						if tc.name == "absent" {
							out.QueryDigest = digest
						}
					}
					op, request, rate = search, auditSearchTransportRequest(auditSearchTransportQuery()), &searchRate.auditListRate
				} else {
					n, listRate, config := auditListFixture(t)
					n.change = func(out *sessionhttp.AuditListResult) {
						out.InvestigationID, out.QueryDigest = tc.id, tc.digest
					}
					op, request, rate = auditListOperation(t, config), auditListRequest(auditListQuery+"&cursor=alc2.previous"), listRate
				}
				w := serveAuditGet(t, op.Handler, request)
				var body map[string]json.RawMessage
				if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &body) != nil {
					t.Fatalf("handle response status=%d, want=%d", w.Code, tc.status)
				}
				if rate.calls != 1 || rate.facts.TenantID() != "tenant-a" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("handle changed original admission, tenant or cookie custody")
				}
				if tc.status != http.StatusOK {
					if len(body) != 1 || string(body["error"]) != `"unavailable"` {
						t.Fatal("malformed handle disclosed partial data, cursor or handle")
					}
					return
				}
				var id, encodedDigest string
				if raw, present := body["investigationId"]; present {
					if json.Unmarshal(raw, &id) != nil || id == "" {
						t.Fatal("optional investigation ID was not a nonempty string")
					}
				}
				if id != string(tc.id) {
					t.Fatal("HTTP response lost or changed the native investigation ID")
				}
				_, hasDigest := body["queryDigest"]
				wantDigest := operation == "search" || tc.id != ""
				if hasDigest != wantDigest {
					t.Fatal("HTTP response did not preserve the profile's query digest presence")
				}
				if hasDigest && (json.Unmarshal(body["queryDigest"], &encodedDigest) != nil || encodedDigest != hex.EncodeToString(digest[:])) {
					t.Fatal("HTTP digest differs from the native retained query digest")
				}
				if body["records"] == nil || body["nextCursor"] == nil || request.Header.Get("Cookie") == "" {
					t.Fatal("handle displaced the ordinary page or original cookie input")
				}
			})
		}
	}
}

func TestAuditInvestigationHandleOpenAPIValidatesOptionalPair(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	for _, operation := range []string{"search", "list"} {
		t.Run(operation, func(t *testing.T) {
			_, _, config := auditListFixture(t)
			op := auditListOperation(t, config)
			if operation == "search" {
				_, _, op = auditSearchTransportFixture(t)
			}
			feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}})
			if err != nil {
				t.Fatal(err)
			}
			_, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			node := parsed.Raw()
			for _, key := range []string{"paths", "/v1/audit/" + operation, "get", "responses", "200", "content", "application/json", "schema"} {
				var ok bool
				node, ok = node.Lookup(key)
				if !ok {
					t.Fatal("missing selected response schema")
				}
			}
			for _, tc := range []struct {
				name  string
				extra string
				valid bool
			}{
				{"absent", "", operation == "list"},
				{"digest only", `,"queryDigest":"` + digest + `"`, operation == "search"},
				{"retained", `,"investigationId":"Investigation-Case_1","queryDigest":"` + digest + `"`, true},
				{"identifier only", `,"investigationId":"Investigation-Case_1"`, false},
				{"empty identifier", `,"investigationId":"","queryDigest":"` + digest + `"`, false},
				{"space identifier", `,"investigationId":"private investigation","queryDigest":"` + digest + `"`, false},
				{"Unicode identifier", `,"investigationId":"private-É","queryDigest":"` + digest + `"`, false},
				{"overlong identifier", `,"investigationId":"` + strings.Repeat("a", 129) + `","queryDigest":"` + digest + `"`, false},
				{"zero digest", `,"investigationId":"Investigation-Case_1","queryDigest":"` + strings.Repeat("0", 64) + `"`, false},
				{"uppercase digest", `,"investigationId":"Investigation-Case_1","queryDigest":"` + strings.ToUpper(digest) + `"`, false},
				{"unknown field", `,"investigationId":"Investigation-Case_1","queryDigest":"` + digest + `","payload":{}`, false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					instance, err := parse.JSON(t.Context(), strings.NewReader(`{"records":[],"nextCursor":""`+tc.extra+`}`), parse.DefaultLimits())
					if err != nil {
						t.Fatal(err)
					}
					report, err := validate.SchemaInstance(t.Context(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
					if err != nil || report.Valid() != tc.valid {
						t.Fatalf("schema valid=%v, want=%v, err=%v", report.Valid(), tc.valid, err)
					}
				})
			}
		})
	}
}
