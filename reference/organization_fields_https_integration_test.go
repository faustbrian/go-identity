//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationFieldsHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organization: true, organizationFields: &referenceOrganizationFieldsFixture{}, postgresBaseline: true,
	})
}

func TestOrganizationFieldsReadDenialUsesSelectedSchemaPolicy(t *testing.T) {
	fixture := &referenceOrganizationFieldsFixture{}
	declared := fixture.configuration()
	policy := &referenceOrganizationFieldsPolicy{delegate: referenceOrganizationPolicy{}, fixture: fixture}
	processor, err := identity.NewResourceAttributeProcessor(declared.Schema, policy, declared.Normalize, declared.Redact, identity.ResourceAttributeProcessorConfig{
		ResourceType: "organization", CreateAction: authorization.Action(organization.Create), UpdateAction: authorization.Action(organization.Update), ReadAction: authorization.Action(organization.Get),
		Clock: clock.System{}, MaximumDuration: time.Second, PolicyID: "organization", PolicyVersion: 9, RedactionReasons: declared.RedactionReasons,
		ValidateCanonicalResourceID: func(context.Context, string) error { return nil }, ValidateValue: declared.Validate,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := identity.ResourceAttributeProjectRequest{TenantID: otpTenant, ResourceID: "organization-a", SchemaVersion: 1,
		Values:  []identity.AttributeUpdate{{Name: "label", Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "Visible"}}}},
		Context: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user-a"}, Action: authorization.Action(organization.Get), Resource: authorization.Resource{Type: "organization", ID: "organization-a"}}},
	}
	if values, err := processor.Project(t.Context(), request); err != nil || len(values) != 1 {
		t.Fatal("ordinary declared field read denied", err)
	}
	fixture.denyRead.Store(true)
	var denied identity.ForbiddenError
	if values, err := processor.Project(t.Context(), request); !errors.As(err, &denied) || len(values) != 0 {
		t.Fatal("selected schema read denial did not reach actual public projection", err)
	}
}

// The ordinary signup fixture supplies the real session and registration. The
// successor enables only the optional organization field profile on those stores.
type referenceOrganizationFieldsFixture struct {
	denyWrite   atomic.Bool
	denyRead    atomic.Bool
	showPrivate atomic.Bool
}

type referenceOrganizationFieldsPolicy struct {
	delegate authorization.Service
	fixture  *referenceOrganizationFieldsFixture
}

func (p *referenceOrganizationFieldsPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	field, _ := c.Request.Resource.Attributes["identity.field"].String()
	schema, _ := c.Request.Resource.Attributes["identity.schema.id"].String()
	version, _ := c.Request.Resource.Attributes["identity.schema.version"].Int()
	write := c.Request.Action == authorization.Action(organization.Create) || c.Request.Action == authorization.Action(organization.Update)
	read := c.Request.Action == authorization.Action(organization.Get)
	deniedWrite := write && field == "protected" && p.fixture.denyWrite.Load()
	// Public Project authorizes the exact schema read, then applies declared
	// output permission and redaction; identity.field is a write-only context.
	deniedRead := read && schema == "reference-organization-fields" && version == 1 && p.fixture.denyRead.Load()
	if c.Request.Resource.Type == "organization" && (deniedWrite || deniedRead) {
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return p.delegate.Decide(ctx, c)
}

func (p *referenceOrganizationFieldsFixture) configuration() *organization.OrganizationFieldsConfig {
	fields := []identity.FieldPolicy{}
	for _, spec := range []struct {
		name string
		kind identity.AttributeKind
	}{
		{"label", identity.AttributeString}, {"enabled", identity.AttributeBool}, {"counter", identity.AttributeInt64},
		{"private", identity.AttributeString}, {"hidden", identity.AttributeString}, {"blocked", identity.AttributeString}, {"protected", identity.AttributeString},
	} {
		fields = append(fields, identity.FieldPolicy{Name: spec.name, Kind: spec.kind, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteAdministrator, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1})
	}
	fields[2].Default = identity.AttributeValue{Kind: identity.AttributeInt64, Scalar: identity.AttributeScalar{Kind: identity.AttributeInt64}}
	fields[3].Sensitivity = identity.SensitivityPersonal
	fields[4].OutputPermission = identity.FieldDenied
	fields[5].InputPermission = identity.FieldDenied
	return &organization.OrganizationFieldsConfig{
		Schema: identity.AttributeSchema{ID: "reference-organization-fields", Version: 1, Fields: fields},
		Normalize: func(_ context.Context, _ identity.NormalizationPolicy, v identity.AttributeScalar) (identity.AttributeScalar, error) {
			return v, nil
		},
		Validate: func(context.Context, identity.FieldPolicy, identity.AttributeValue) error { return nil },
		Redact: func(_ context.Context, in identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
			out := identity.RedactionPolicyDecision{PolicyID: "organization", PolicyVersion: 9, Reason: "field-profile"}
			for _, name := range in.Fields {
				if name.Value == "private" && !p.showPrivate.Load() {
					out.RedactedFields = append(out.RedactedFields, name)
				} else {
					out.VisibleFields = append(out.VisibleFields, name)
				}
			}
			return out, nil
		}, RedactionReasons: []identity.PolicyReason{"field-profile"},
	}
}

func (p *referenceOrganizationFieldsFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, ordinary reference.FeatureSet, cookies []*http.Cookie, csrf string) {
	t.Helper()
	sessions, err := ordinary.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	legacyOwner, err := ordinary.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	if reader, err := ordinary.OrganizationFields(); err == nil || reader != nil {
		t.Fatal("ordinary profile implicitly selected fields")
	}
	key, err := identity.NewIdempotencyKey([]byte("fields-legacy-create"))
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := legacyOwner.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key, Name: "Legacy", Slug: "legacy-fields", CorrelationID: "fields-legacy"}, "127.0.0.1")
	if err != nil || legacy.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create legacy organization without optional field storage", err)
	}

	org, transport := *c.Organization, *c.HTTPOrganization
	org.OrganizationFields = p.configuration()
	org.ConfigurationID = "reference-organization-fields-v1"
	transport.Create, transport.Update, transport.Get, transport.OrganizationFields = true, true, true, true
	c.Organization, c.HTTPOrganization = &org, &transport
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected fields initialized before optional history")
	}
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres"})
	if len(apply.Plan.Steps) != 1 {
		t.Fatal("optional organization fields rewrote an installed migration prefix", len(apply.Plan.Steps))
	}
	apply.CommandID = commandIDForReference(t)
	apply.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("reference-fields-optional-history"))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("apply optional field history", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize native typed fields", err)
	}
	server, err := reference.NewServer(serverConfig, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	api := httptest.NewTLSServer(server.Handler())
	t.Cleanup(api.Close)
	client := api.Client()
	client.Timeout = 5 * time.Second
	call := func(method, path, body, key string, want int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, api.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+owner.auth.Bearer.Token())
		if body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("ordinary selected fields HTTPS", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 32769))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 32768 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(wire, []byte(owner.auth.Bearer.Token())) {
			t.Fatal("field response lost bounded no-store custody")
		}
		if response.StatusCode != want {
			t.Fatalf("%s: HTTP %d, want %d: %s", path, response.StatusCode, want, wire)
		}
		return wire
	}
	read := func(id organization.ID) organizationhttp.OrganizationFieldsResponse {
		t.Helper()
		var result organizationhttp.OrganizationFieldsResponse
		wire := call(http.MethodGet, "/v1/organization/get?organizationID="+url.QueryEscape(string(id))+"&view=fields", "", "", 200)
		decoder := json.NewDecoder(bytes.NewReader(wire))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&result) != nil || decoder.Decode(new(any)) != io.EOF {
			t.Fatal("selected view fabricated membership or invalid fields")
		}
		return result
	}
	legacyView := read(legacy.OrganizationID)
	if legacyView.Schema != nil || len(legacyView.Fields) != 0 || legacyView.Organization.Version != 1 {
		t.Fatal("legacy organization gained read defaults")
	}
	createBody := `{"name":"Typed","slug":"typed-fields","schemaVersion":1,"fields":[{"name":"label","kind":"string","value":"Engineering"},{"name":"enabled","kind":"bool","value":false},{"name":"private","kind":"string","value":"Private metadata"},{"name":"hidden","kind":"string","value":"Never output"}]}`
	var created, replay organizationhttp.MutationResponse
	if json.Unmarshal(call(http.MethodPost, "/v1/organization/create", createBody, "reference-fields-create", 200), &created) != nil || !created.Committed || created.Recovery == nil || created.Recovery.SchemaID != "organization-fields" {
		t.Fatal("selected create lost original native receipt")
	}
	if json.Unmarshal(call(http.MethodPost, "/v1/organization/create", createBody, "reference-fields-create", 200), &replay) != nil || replay.CommandID != created.CommandID || replay.OrganizationID != created.OrganizationID || replay.AfterVersion != 1 {
		t.Fatal("exact create replay did not recover original outcome")
	}
	assertFields := func(view organizationhttp.OrganizationFieldsResponse, label string, version uint64, private bool) {
		t.Helper()
		if view.Schema == nil || view.Schema.ID != "reference-organization-fields" || view.Schema.Version != 1 || view.Organization.Version != version {
			t.Fatal("selected view lost schema/version")
		}
		values := map[string]json.RawMessage{}
		for _, field := range view.Fields {
			values[field.Name] = field.Value
		}
		wantLabel, _ := json.Marshal(label)
		wantCount := 3
		if private {
			wantCount++
		}
		if len(values) != wantCount || !bytes.Equal(values["label"], wantLabel) || string(values["enabled"]) != "false" || string(values["counter"]) != `"0"` || (values["private"] != nil) != private || values["hidden"] != nil {
			t.Fatal("typed/default/false or output policy/redaction changed")
		}
		if private && string(values["private"]) != `"Private metadata"` {
			t.Fatal("current redaction policy did not reveal the original typed value")
		}
	}
	assertFields(read(created.OrganizationID), "Engineering", 1, false)
	updateBody := fmt.Sprintf(`{"organizationID":%q,"organizationVersion":1,"name":"Typed","slug":"typed-fields","schemaVersion":1,"fields":[{"name":"label","kind":"string","value":"Changed"}]}`, created.OrganizationID)
	var updated, repeated organizationhttp.MutationResponse
	if json.Unmarshal(call(http.MethodPost, "/v1/organization/update", updateBody, "reference-fields-update", 200), &updated) != nil || updated.BeforeVersion != 1 || updated.AfterVersion != 2 {
		t.Fatal("actual field-only update did not advance original version")
	}
	if json.Unmarshal(call(http.MethodPost, "/v1/organization/update", updateBody, "reference-fields-update", 200), &repeated) != nil || repeated.CommandID != updated.CommandID || repeated.AfterVersion != 2 {
		t.Fatal("exact field update replay changed original outcome")
	}
	call(http.MethodPost, "/v1/organization/update", strings.Replace(updateBody, "Changed", "Other", 1), "reference-fields-update", 409)
	assertFields(read(created.OrganizationID), "Changed", 2, false)
	currentBody := strings.Replace(updateBody, `"organizationVersion":1`, `"organizationVersion":2`, 1)
	call(http.MethodPost, "/v1/organization/update", currentBody, "reference-fields-noop", 409)
	p.denyWrite.Store(true)
	call(http.MethodPost, "/v1/organization/update", strings.Replace(currentBody, `"label"`, `"protected"`, 1), "reference-fields-write-denied", 403)
	p.denyWrite.Store(false)
	call(http.MethodPost, "/v1/organization/update", strings.Replace(currentBody, `"label"`, `"blocked"`, 1), "reference-fields-input-denied", 403)
	assertFields(read(created.OrganizationID), "Changed", 2, false)
	p.denyRead.Store(true)
	denied := call(http.MethodGet, "/v1/organization/get?organizationID="+url.QueryEscape(string(created.OrganizationID))+"&view=fields", "", "", 403)
	if bytes.Contains(denied, []byte("Changed")) || bytes.Contains(denied, []byte(`"fields"`)) {
		t.Fatal("selected-schema read denial disclosed partial metadata")
	}
	p.denyRead.Store(false)
	p.showPrivate.Store(true)
	assertFields(read(created.OrganizationID), "Changed", 2, true)
	defaultView := call(http.MethodGet, "/v1/organization/get?organizationID="+url.QueryEscape(string(created.OrganizationID)), "", "", 200)
	if !bytes.Contains(defaultView, []byte(`"membership"`)) || bytes.Contains(defaultView, []byte(`"fields"`)) {
		t.Fatal("default get changed its original wire")
	}
}
