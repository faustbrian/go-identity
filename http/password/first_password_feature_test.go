package passwordhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func TestFirstPasswordFeatureSelectsOriginalOwnerAndExactWire(t *testing.T) {
	for _, scenario := range []string{"success", "unknown", "committed-error", "not-committed", "conflict", "busy", "missing-key", "duplicate-key", "cookie-only", "csrf-alternative", "inactive", "rate", "host", "method", "plaintext", "origin"} {
		t.Run(scenario, func(t *testing.T) {
			f, c, o := newFirstPassword(t)
			feature, err := passwordhttp.NewFirstPasswordFeature(c)
			if err != nil {
				t.Fatal(err)
			}
			if o.calls != 0 || f.reader.calls != 0 || f.rate.calls != 0 {
				t.Fatal("construction performed native IO")
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil || len(ops) != 1 || ops[0].Record.OperationID != "identity.password.set" || ops[0].Record.CSRFOrigin != (identityhttp.CSRFPolicy{Mode: identityhttp.CSRFNone}) || ops[0].Record.Idempotency != "keyed" || ops[0].Wire == nil {
				t.Fatal("wrong explicit first-password profile")
			}
			h, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
			if err != nil {
				t.Fatal(err)
			}
			var document struct {
				Paths map[string]map[string]struct {
					Security   []map[string][]string `json:"security"`
					Parameters []struct {
						Name, In string
						Required bool
					} `json:"parameters"`
				} `json:"paths"`
				Components struct {
					SecuritySchemes map[string]map[string]string `json:"securitySchemes"`
				} `json:"components"`
			}
			if json.Unmarshal(doc.JSON(), &document) != nil || len(document.Paths) != 1 || doc.Version() != "3.1.1" {
				t.Fatal("unselected sibling metadata exposed")
			}
			operation := document.Paths["/v1/password/set"]["post"]
			if len(operation.Security) != 1 || len(operation.Security[0]) != 1 || operation.Security[0]["FirstPasswordEmailOTPBearer"] == nil || len(operation.Parameters) != 1 || operation.Parameters[0].Name != "Idempotency-Key" || operation.Parameters[0].In != "header" || !operation.Parameters[0].Required || len(document.Components.SecuritySchemes) != 1 || document.Components.SecuritySchemes["FirstPasswordEmailOTPBearer"]["type"] != "http" || document.Components.SecuritySchemes["FirstPasswordEmailOTPBearer"]["scheme"] != "bearer" {
				t.Fatal("wire changed bearer-only keyed custody")
			}
			r := firstPasswordRequest(f)
			want, media := 200, "application/json"
			switch scenario {
			case "unknown":
				o.result.Outcome, o.err = identity.CommitOutcomeUnknown, context.DeadlineExceeded
				want = 503
			case "committed-error":
				o.err = context.DeadlineExceeded
				want = 503
			case "not-committed":
				o.result.Outcome = identity.CommitOutcomeNotCommitted
				o.result.CredentialVersion = 0
				o.err = identity.ForbiddenError{}
				want = 403
			case "conflict":
				o.result.CommandID, o.result.Outcome, o.result.CredentialVersion, o.err = "", identity.CommitOutcomeConflict, 0, identity.ConflictError{}
				want = 409
			case "busy":
				o.result.Outcome, o.result.CredentialVersion, o.err = identity.CommitOutcomeInProgress, 0, identity.InProgressError{RetryAfter: time.Second}
				want = 409
			case "missing-key":
				r.Header.Del("Idempotency-Key")
				want = 400
			case "duplicate-key":
				r.Header.Add("Idempotency-Key", "duplicate")
				want = 400
			case "cookie-only":
				r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: f.wire})
				r.Header.Del("Authorization")
				want = 400
			case "csrf-alternative":
				r.Header.Set("X-CSRF-Token", "alternative")
				want = 400
			case "inactive":
				f.reader.observation.Active = false
				want = 401
			case "rate":
				f.rate.limited = true
				want = 429
			case "host":
				r.Host = "foreign.example"
				want = 421
			case "method":
				r.Method = http.MethodGet
				want = 405
			case "plaintext":
				r.TLS = nil
				r.URL.Scheme = "http"
				want = 403
			case "origin":
				r.Header.Set("Origin", "https://foreign.example")
				want, media = 403, "text/plain"
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != want || w.Header().Get("Cache-Control") != "no-store" || len(w.Header().Values("Set-Cookie")) != 0 || w.Header().Get("X-CSRF-Token") != "" {
				t.Fatalf("unsafe actual selected response: status=%d wanted=%d", w.Code, want)
			}
			parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			schema := parsed.Raw()
			for _, key := range []string{"paths", "/v1/password/set", "post", "responses", strconv.Itoa(w.Code), "content", media, "schema"} {
				var ok bool
				schema, ok = schema.Lookup(key)
				if !ok {
					t.Fatalf("actual response lacks wire schema %s", key)
				}
			}
			body := w.Body.Bytes()
			if media == "text/plain" {
				body, _ = json.Marshal(w.Body.String())
			}
			instance, err := parse.JSON(context.Background(), bytes.NewReader(body), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(context.Background(), parsed, schema, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || !report.Valid() {
				t.Fatalf("actual selected response rejected: %v %+v", err, report.Diagnostics())
			}
			if scenario != "success" {
				return
			}
			requestSchema := parsed.Raw()
			for _, key := range []string{"paths", "/v1/password/set", "post", "requestBody", "content", "application/json", "schema"} {
				requestSchema, _ = requestSchema.Lookup(key)
			}
			for _, candidate := range []struct {
				body  string
				valid bool
			}{
				{`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":" synthetic first password "}`, true},
				{`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":""}`, false},
				{`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password","tenantID":"other"}`, false},
				{`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password","userID":"other"}`, false},
				{`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password","proofID":"other"}`, false},
				{`{"sendCommandID":"BgYGBgYGBgYGBgYGBgYGBg","code":"123456","newPassword":"password","idempotencyKey":"other"}`, false},
			} {
				value, err := parse.JSON(context.Background(), strings.NewReader(candidate.body), parse.DefaultLimits())
				if err != nil {
					t.Fatal(err)
				}
				report, err := validate.SchemaInstance(context.Background(), parsed, requestSchema, value, validate.InstanceOptions{Direction: validate.DirectionRequest})
				if err != nil || report.Valid() != candidate.valid {
					t.Fatal("closed first-password request schema changed")
				}
			}
			var altered map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &altered)
			altered["bearer"] = "forbidden"
			badWire, _ := json.Marshal(altered)
			bad, _ := parse.JSON(context.Background(), bytes.NewReader(badWire), parse.DefaultLimits())
			report, err = validate.SchemaInstance(context.Background(), parsed, schema, bad, validate.InstanceOptions{})
			if err != nil || report.Valid() {
				t.Fatal("first-password result schema admitted credential output")
			}
		})
	}
}

func TestFirstPasswordFeatureDisabledAndInvalidSelection(t *testing.T) {
	f, _, o := newFirstPassword(t)
	h, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, firstPasswordRequest(f))
	if w.Code != 404 || len(doc.Operations()) != 0 || o.calls != 0 || f.reader.calls != 0 {
		t.Fatal("omission exposed first-password route/metadata")
	}
	if feature, err := passwordhttp.NewFirstPasswordFeature(passwordhttp.FirstPasswordConfig{}); err == nil || feature.ID() != "" {
		t.Fatal("invalid selected owner returned a partial feature")
	}
}

func TestFirstPasswordFeaturePreservesTypedSourceMiddleware(t *testing.T) {
	f, c, o := newFirstPassword(t)
	observed := false
	m := []identityhttp.MiddlewareDescriptor{{Owner: "identity/password", Middleware: identityhttp.Middleware{Name: "observe-original-source", Phase: identityhttp.MiddlewareAfterAuth, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s, ok := identityhttp.PipelineValue[passwordhttp.FirstPasswordState](r)
			tenant, user, present := s.Principal()
			if !ok || !present || tenant != "tenant-a" || user != "user-a" {
				t.Fatal("selected factory lost typed original source")
			}
			observed = true
			next.ServeHTTP(w, r)
		})
	}}}}
	feature, err := passwordhttp.NewFirstPasswordFeatureWithMiddleware(c, m)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, firstPasswordRequest(f))
	if w.Code != 200 || !observed || o.calls != 1 {
		t.Fatal("selected factory replaced original owner pipeline")
	}
}
