package sessionhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

type getDisplayProvider func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error)

func (p getDisplayProvider) Enrich(ctx context.Context, source session.Session, schema session.EnrichmentSchema) (session.Enrichment, error) {
	return p(ctx, source, schema)
}

func getDisplayConfig(provider session.SessionEnricher) *sessionhttp.GetEnrichmentConfig {
	return &sessionhttp.GetEnrichmentConfig{
		Provider: provider,
		Config: session.EnrichmentConfig{
			Schema:          session.EnrichmentSchema{Version: 7, FieldNames: []string{"label"}, MaxBytes: 128},
			MaximumDuration: time.Second,
			FailurePolicy:   session.EnrichmentFail,
		},
	}
}

func readWithDisplayHandler(t *testing.T, handler http.Handler, request *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Header().Get("Cache-Control") != "no-store" || len(response.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("display projection changed session transport or enabled response caching")
	}
	return response
}

func TestGetHTTPEnrichmentUsesFrozenOptInAndRerunsEveryAdmittedRead(t *testing.T) {
	for _, transport := range []session.CredentialKind{session.CredentialCookie, session.CredentialBearer} {
		name := "cookie"
		if transport == session.CredentialBearer {
			name = "bearer"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, transport)
			before := f.observation
			calls := 0
			label := "Display label"
			selected := getDisplayConfig(getDisplayProvider(func(ctx context.Context, source session.Session, schema session.EnrichmentSchema) (session.Enrichment, error) {
				calls++
				if _, bounded := ctx.Deadline(); !bounded {
					t.Error("display callback has no request budget")
				}
				if source != before.Session || schema.Version != 7 || len(schema.FieldNames) != 2 || schema.FieldNames[0] != "label" || schema.FieldNames[1] != "userID" {
					t.Fatal("display callback lost the admitted source or frozen schema")
				}
				schema.FieldNames[0] = "callback-owned"
				return session.Enrichment{Values: []string{label, "Display user label"}}, nil
			}))
			selected.Config.Schema.FieldNames = []string{"label", "userID"}
			f.config.Enrichment = selected
			handler, err := sessionhttp.NewGetHandler(f.config)
			if err != nil {
				t.Fatal(err)
			}
			if calls != 0 || f.calls.Load() != 0 {
				t.Fatal("construction performed owner or display IO")
			}
			selected.Config.Schema.Version = 8
			selected.Config.Schema.FieldNames[0] = "caller-owned"
			selected.Provider = getDisplayProvider(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
				t.Fatal("handler retained caller-owned provider selection")
				return session.Enrichment{}, nil
			})

			for read := 1; read <= 2; read++ {
				response := readWithDisplayHandler(t, handler, request(f, true))
				var got struct {
					Authenticated bool
					Principal     sessionhttp.Principal
					Session       sessionhttp.Session
					Enrichment    struct {
						SchemaVersion string            `json:"schemaVersion"`
						Values        map[string]string `json:"values"`
					}
				}
				if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &got) != nil || !got.Authenticated {
					t.Fatal("admitted session lost its successful response")
				}
				if got.Enrichment.SchemaVersion != "7" || len(got.Enrichment.Values) != 2 || got.Enrichment.Values["label"] != label || got.Enrichment.Values["userID"] != "Display user label" {
					t.Fatal("display values were cached, renamed, flattened or serialized outside their versioned envelope")
				}
				if got.Principal != (sessionhttp.Principal{TenantID: "tenant-a", UserID: "user-a"}) || got.Session.ID != "session-a" {
					t.Fatal("display field replaced admitted principal or session metadata")
				}
				if calls != read || f.calls.Load() != int32(read) || f.observation != before {
					t.Fatal("ordinary read reused display data or changed backing session state")
				}
				label = "Updated display label"
			}
		})
	}
}

func TestGetHTTPEnrichmentRemainsAbsentWithoutOptIn(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	response := serve(t, f, request(f, true))
	var got map[string]json.RawMessage
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &got) != nil {
		t.Fatal("ordinary session read failed")
	}
	if _, exists := got["enrichment"]; exists {
		t.Fatal("unselected display projection changed the default response")
	}
}

func TestGetHTTPEnrichmentNeverRunsWithoutActiveAuthentication(t *testing.T) {
	for _, scenario := range []string{"absent", "inactive", "guest", "owner-error", "invalid-host"} {
		t.Run(scenario, func(t *testing.T) {
			f := newFixture(t, session.CredentialCookie)
			r := request(f, true)
			wantStatus := http.StatusOK
			switch scenario {
			case "absent":
				r = request(f, false)
			case "inactive":
				f.observation.Active = false
			case "guest":
				guest := newGuestReadFixture(t)
				f, r = guest.base, guest.request()
			case "owner-error":
				f.fail.Store(true)
				wantStatus = http.StatusServiceUnavailable
			case "invalid-host":
				r.Host = "unknown.example"
				wantStatus = http.StatusMisdirectedRequest
			}
			calls := 0
			f.config.Enrichment = getDisplayConfig(getDisplayProvider(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
				calls++
				return session.Enrichment{Values: []string{"Display label"}}, nil
			}))
			response := serve(t, f, r)
			var got map[string]json.RawMessage
			if response.Code != wantStatus || json.Unmarshal(response.Body.Bytes(), &got) != nil || calls != 0 {
				t.Fatal("display callback ran without an admitted active authenticated session")
			}
			if _, exists := got["enrichment"]; exists || strings.Contains(response.Body.String(), "private") {
				t.Fatal("unavailable authentication disclosed display data or backend diagnostics")
			}
		})
	}
}

func TestGetHTTPEnrichmentRunsOnlyAfterRateAdmission(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	for read := 0; read < 100; read++ {
		if response := serve(t, f, request(f, true)); response.Code != http.StatusOK {
			t.Fatal("fixture exhausted admission before the declared request budget")
		}
	}
	calls := 0
	f.config.Enrichment = getDisplayConfig(getDisplayProvider(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
		calls++
		return session.Enrichment{Values: []string{"Display label"}}, nil
	}))
	response := serve(t, f, request(f, true))
	if response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" || calls != 0 || strings.Contains(response.Body.String(), "Display label") {
		t.Fatal("rate-denied read invoked or disclosed display projection")
	}
}

func TestGetHTTPEnrichmentCannotExtendOriginalAuthenticationValidity(t *testing.T) {
	f := newFixture(t, session.CredentialCookie)
	now := f.config.Now()
	f.config.Now = func() time.Time { return now }
	calls := 0
	f.config.Enrichment = getDisplayConfig(getDisplayProvider(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
		calls++
		now = f.observation.ValidUntil
		return session.Enrichment{Values: []string{"Display label"}}, nil
	}))
	response := serve(t, f, request(f, true))
	if response.Code != http.StatusServiceUnavailable || calls != 1 || strings.Contains(response.Body.String(), "Display label") || strings.Contains(response.Body.String(), "user-a") {
		t.Fatal("display work renewed or outlived original authenticated custody")
	}
}

func TestGetHTTPEnrichmentFailurePolicyPreservesRedactionAndOmission(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		policy session.EnrichmentFailurePolicy
		status int
	}{
		{"error-fail", session.EnrichmentFail, http.StatusServiceUnavailable},
		{"error-omit", session.EnrichmentOmit, http.StatusOK},
		{"panic-fail", session.EnrichmentFail, http.StatusServiceUnavailable},
		{"panic-omit", session.EnrichmentOmit, http.StatusOK},
		{"malformed-omit", session.EnrichmentOmit, http.StatusServiceUnavailable},
		{"cancelled-omit", session.EnrichmentOmit, http.StatusServiceUnavailable},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			f := newFixture(t, session.CredentialCookie)
			calls := 0
			f.config.Enrichment = getDisplayConfig(getDisplayProvider(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
				calls++
				if strings.HasPrefix(scenario.name, "panic") {
					panic("private display diagnostic")
				}
				if scenario.name == "malformed-omit" {
					return session.Enrichment{Values: []string{"Display label", "Extra value"}}, nil
				}
				if scenario.name == "cancelled-omit" {
					return session.Enrichment{}, context.Canceled
				}
				return session.Enrichment{}, errors.New("private display diagnostic")
			}))
			f.config.Enrichment.Config.FailurePolicy = scenario.policy
			response := serve(t, f, request(f, true))
			var got map[string]json.RawMessage
			if response.Code != scenario.status || json.Unmarshal(response.Body.Bytes(), &got) != nil || calls != 1 {
				t.Fatal("display failure did not preserve the selected fail-or-omit policy")
			}
			if _, exists := got["enrichment"]; exists || strings.Contains(response.Body.String(), "private") || strings.Contains(response.Body.String(), "Display label") {
				t.Fatal("failed projection disclosed partial data, diagnostics or a null/empty enrichment member")
			}
			if scenario.status == http.StatusOK && string(got["authenticated"]) != "true" {
				t.Fatal("optional display failure discarded valid authentication")
			}
		})
	}
}

func TestGetHTTPEnrichmentRejectsInvalidConfigurationWithoutIO(t *testing.T) {
	for _, invalid := range []string{"missing-provider", "zero-version", "missing-fields", "zero-budget"} {
		t.Run(invalid, func(t *testing.T) {
			f := newFixture(t, session.CredentialCookie)
			calls := 0
			f.config.Enrichment = getDisplayConfig(getDisplayProvider(func(context.Context, session.Session, session.EnrichmentSchema) (session.Enrichment, error) {
				calls++
				return session.Enrichment{Values: []string{"Display label"}}, nil
			}))
			switch invalid {
			case "missing-provider":
				f.config.Enrichment.Provider = nil
			case "zero-version":
				f.config.Enrichment.Config.Schema.Version = 0
			case "missing-fields":
				f.config.Enrichment.Config.Schema.FieldNames = nil
			case "zero-budget":
				f.config.Enrichment.Config.MaximumDuration = 0
			}
			if _, err := sessionhttp.NewGetHandler(f.config); err == nil || calls != 0 || f.calls.Load() != 0 {
				t.Fatal("invalid display selection constructed or caused owner/display IO")
			}
		})
	}
}
