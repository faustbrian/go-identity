package apikeyhttp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func TestUserCreationMetadataPreservesPresenceAtNativePort(t *testing.T) {
	for _, value := range []string{"", `{}`, `{"label":"nightly"}`} {
		t.Run(value, func(t *testing.T) {
			f := newFixture(t)
			f.config.UserCreateMetadata = true
			body := userCreationMetadataBody(value)
			w := httptest.NewRecorder()
			fixtureHandler(t, f).ServeHTTP(w, f.request("create", body))
			if w.Code != http.StatusForbidden || f.native.calls != 1 || f.native.create.Validate() != nil || (f.native.create.Metadata == nil) != (value == "") {
				t.Fatal("selected USER metadata did not reach current native owner with original presence", w.Code)
			}
			if value != "" {
				var expected map[string]string
				if json.Unmarshal([]byte(value), &expected) != nil || !maps.Equal(f.native.create.Metadata.Fields(), expected) {
					t.Fatal("selected USER creation changed supplied metadata")
				}
			}
		})
	}
}

func TestUserCreationMetadataDeniesBeforeAuthorityUnlessSelectedAndBounded(t *testing.T) {
	for _, value := range []string{`null`, `[]`, `{"label":null}`, `{"label":{}}`, `{"invalid key":"value"}`, `{"label":"` + strings.Repeat("a", 257) + `"}`, `{"label":"first","label":"second"}`} {
		f := newFixture(t)
		f.config.UserCreateMetadata = true
		w := httptest.NewRecorder()
		fixtureHandler(t, f).ServeHTTP(w, f.request("create", userCreationMetadataBody(value)))
		if w.Code != 400 || f.native.calls != 0 || f.sessions.calls != 0 || f.rate.calls != 0 {
			t.Fatal("malformed USER creation metadata reached authority", w.Code)
		}
	}
	f := newFixture(t)
	w := httptest.NewRecorder()
	fixtureHandler(t, f).ServeHTTP(w, f.request("create", userCreationMetadataBody(`{}`)))
	if w.Code != 400 || f.native.calls != 0 || f.sessions.calls != 0 || f.rate.calls != 0 {
		t.Fatal("default USER creation admitted unselected metadata", w.Code)
	}
}

func TestUserCreationMetadataRequiresCreateAndCompleteBodyBudget(t *testing.T) {
	f := newFixture(t)
	f.config.UserCreateMetadata = true
	f.config.Create = false
	if _, err := NewFeature(f.config); err != identityhttp.ErrInvalidInput {
		t.Fatal("USER metadata selected without creation")
	}
	f.config.Create = true
	// Four root members, all64 permissions and all16 metadata members.
	f.config.Network.Limits.MaximumFields = 83
	if _, err := NewFeature(f.config); err != identityhttp.ErrInvalidInput {
		t.Fatal("selected USER metadata cannot carry the complete body")
	}
	f.config.Network.Limits.MaximumFields = 84
	if _, err := NewFeature(f.config); err != nil {
		t.Fatal("complete USER creation metadata body rejected", err)
	}
	permissions := make([]string, 64)
	for i := range permissions {
		permissions[i] = fmt.Sprintf("read.%02d", i)
	}
	metadata := make(map[string]string, 16)
	for i := range 16 {
		metadata[fmt.Sprintf("field_%02d", i)] = "private creation metadata"
	}
	body, err := json.Marshal(map[string]any{"name": "consumer key", "permissions": permissions, "expiresAt": "2026-10-29T12:00:00Z", "metadata": metadata})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	fixtureHandler(t, f).ServeHTTP(w, f.request("create", string(body)))
	if w.Code != http.StatusForbidden || f.native.calls != 1 || len(f.native.create.Permissions) != 64 || f.native.create.Metadata == nil || !maps.Equal(f.native.create.Metadata.Fields(), metadata) {
		t.Fatal("complete selected USER body did not reach native creation", w.Code)
	}
}

func userCreationMetadataBody(value string) string {
	body := `{"name":"consumer key","permissions":["read"],"expiresAt":"2026-10-29T12:00:00Z"`
	if value != "" {
		body += `,"metadata":` + value
	}
	return body + `}`
}

func TestUserCreationMetadataSelectedRequestSchemaMatchesHandler(t *testing.T) {
	for _, selection := range []struct{ user, organization, organizationMetadata bool }{
		{}, {user: true}, {organization: true},
		{organization: true, organizationMetadata: true},
		{user: true, organization: true},
		{user: true, organization: true, organizationMetadata: true},
	} {
		f := newFixture(t)
		organization := &organizationWireOwner{}
		f.config.UserCreateMetadata = selection.user
		f.config.OrganizationOwned = selection.organization
		f.config.OrganizationCreateMetadata = selection.organizationMetadata
		f.config.OrganizationCreator = organization
		feature, err := NewFeature(f.config)
		if err != nil {
			t.Fatal(err)
		}
		ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		handler, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: 3 * time.Second, Document: identityhttp.DocumentConfig{Title: "USER creation metadata", Version: "1"}}, ops, nil)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		schema := parsed.Raw()
		for _, name := range []string{"paths", "/v1/apikey/create", "post", "requestBody", "content", "application/json", "schema"} {
			var present bool
			schema, present = schema.Lookup(name)
			if !present {
				t.Fatal("selected create request schema absent")
			}
		}
		for _, requestedOrganization := range []bool{false, true} {
			for _, value := range []string{"", `{}`, `{"label":"nightly"}`, `null`} {
				body := userCreationMetadataBody(value)
				if requestedOrganization {
					body = strings.TrimSuffix(body, "}") + `,"organizationID":"org-a"}`
				}
				instance, err := parse.JSON(t.Context(), strings.NewReader(body), parse.DefaultLimits())
				if err != nil {
					t.Fatal(err)
				}
				report, err := validate.SchemaInstance(t.Context(), parsed, schema, instance, validate.InstanceOptions{Direction: validate.DirectionRequest})
				metadataSelected := selection.user
				if requestedOrganization {
					metadataSelected = selection.organizationMetadata
				}
				want := (!requestedOrganization || selection.organization) && (value == "" || metadataSelected && value != "null")
				if err != nil || report.Valid() != want {
					t.Fatal("owner-specific creation metadata schema differs from request contract", selection, requestedOrganization, value, err)
				}
				before := f.native.calls + organization.calls
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, f.request("create", body))
				if (f.native.calls+organization.calls == before+1) != want || !want && w.Code != 400 {
					t.Fatal("actual owner-specific creation metadata router differs from schema", selection, requestedOrganization, value, w.Code)
				}
				if want && value == "" {
					metadata := f.native.create.Metadata
					if requestedOrganization {
						metadata = organization.request.Metadata
					}
					if metadata != nil {
						t.Fatal("omitted metadata became an explicit empty object")
					}
				}
			}
		}
	}
}

func TestUserCreationMetadataResponseSchemaAndOriginalRevealCustody(t *testing.T) {
	for _, value := range []string{"", `{}`, `{"label":"nightly"}`} {
		t.Run(value, func(t *testing.T) {
			f := newFixture(t)
			f.config.UserCreateMetadata = true
			initial, receipt := wireFixtureResult(t, f, "create", identity.CommitOutcomeCommitted, false)
			record, _ := initial.Record()
			var expected map[string]string
			if value != "" {
				if err := json.Unmarshal([]byte(value), &expected); err != nil {
					t.Fatal(err)
				}
				metadata, err := apikey.NewMetadata(expected)
				if err != nil {
					t.Fatal(err)
				}
				record.Metadata = metadata
			}
			configuration, err := apikey.NewConfiguration(apikey.ConfigurationSpec{ID: record.ConfigurationID, Revision: record.ConfigurationRevision, State: apikey.ConfigurationActive, Issuer: record.Issuer, Environment: record.Environment, Audience: record.Audience, PermissionReduction: apikey.PermissionReductionNarrow, MaximumLifetime: 90 * 24 * time.Hour, MaximumRead: time.Second, ClockUncertainty: time.Second, DecisionRaceBudget: time.Second, Quota: apikey.QuotaUnlimited, Cache: apikey.CacheDisabled})
			if err != nil {
				t.Fatal(err)
			}
			secret, err := apikey.GenerateSecret()
			if err != nil {
				t.Fatal(err)
			}
			issued, err := apikey.NewIssuanceResult(configuration, receipt, &record, secret)
			if err != nil {
				t.Fatal(err)
			}
			f.native.issued = &issued
			feature, err := NewFeature(f.config)
			if err != nil {
				t.Fatal(err)
			}
			ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			handler, doc, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: f.config.Network, HandlerTimeout: 3 * time.Second, Document: identityhttp.DocumentConfig{Title: "USER creation metadata", Version: "1"}}, ops, nil)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			schema := parsed.Raw()
			for _, name := range []string{"paths", "/v1/apikey/create", "post", "responses", "200", "content", "application/json", "schema"} {
				var present bool
				schema, present = schema.Lookup(name)
				if !present {
					t.Fatal("selected create response schema absent")
				}
			}
			for attempt := range 2 {
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, f.request("create", userCreationMetadataBody(value)))
				var response struct {
					Secret string `json:"secret"`
					Key    struct {
						Metadata *map[string]string `json:"metadata"`
					} `json:"key"`
				}
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil || (response.Secret != "") != (attempt == 0) || (response.Key.Metadata == nil) != (value == "") {
					t.Fatal("selected response changed original metadata or reveal custody", w.Code)
				}
				if response.Key.Metadata != nil && !maps.Equal(*response.Key.Metadata, expected) {
					t.Fatal("selected response changed original private fields")
				}
				body, err := parse.JSON(t.Context(), bytes.NewReader(w.Body.Bytes()), parse.DefaultLimits())
				if err != nil {
					t.Fatal(err)
				}
				report, err := validate.SchemaInstance(t.Context(), parsed, schema, body, validate.InstanceOptions{Direction: validate.DirectionResponse})
				if err != nil || !report.Valid() {
					t.Fatal("actual USER creation response violates selected schema", err)
				}
			}
		})
	}
}
