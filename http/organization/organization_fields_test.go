package organizationhttp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	organization "github.com/faustbrian/go-organization"
)

type organizationFieldsPort struct {
	native  *nativePort
	profile organization.OrganizationFieldsProfile
	create  organization.OrganizationFieldsCreateOperationRequest
	update  organization.OrganizationFieldsUpdateOperationRequest
	view    organization.OrganizationFieldsView
	change  func(*organization.StoreResult)
	calls   int
}

func (p *organizationFieldsPort) mutation(ctx context.Context, op organization.Operation, auth organization.Authentication, version uint64) (organization.StoreResult, error) {
	p.calls++
	out, err := p.native.mutation(ctx, op, auth, "organization-a", "user-a")
	out.Receipt.Binding.SchemaID = "organization-fields"
	out.Receipt.Feature.Operation.SchemaID = "organization-fields"
	if out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		out.Receipt.Feature.BeforeVersion, out.Receipt.Feature.AfterVersion = version, version+1
	}
	if p.change != nil {
		p.change(&out)
	}
	return out, err
}
func (p *organizationFieldsPort) CreateFields(ctx context.Context, r organization.OrganizationFieldsCreateOperationRequest, network string) (organization.StoreResult, error) {
	p.create, p.native.network = r, network
	return p.mutation(ctx, organization.Create, r.Authentication, 0)
}
func (p *organizationFieldsPort) UpdateFields(ctx context.Context, r organization.OrganizationFieldsUpdateOperationRequest, network string) (organization.StoreResult, error) {
	p.update, p.native.network = r, network
	return p.mutation(ctx, organization.Update, r.Authentication, r.OrganizationVersion)
}
func (p *organizationFieldsPort) GetOrganizationFields(ctx context.Context, r organization.ReadRequest) (organization.OrganizationFieldsView, error) {
	p.calls++
	p.native.lastRead = r
	if _, ok := ctx.Deadline(); !ok {
		p.native.t.Fatal("unbounded field read")
	}
	return p.view, p.native.err
}

func selectOrganizationFields(f *fixture) *organizationFieldsPort {
	profile := organization.OrganizationFieldsProfile{SchemaID: "organization-extra", SchemaVersion: 3, Fingerprint: [32]byte{1}}
	p := &organizationFieldsPort{native: f.port, profile: profile, view: organization.OrganizationFieldsView{
		Organization: organization.Organization{ID: "organization-a", TenantID: "tenant-a", Name: "Native organization", Slug: "native-org", Version: 2, Active: true},
		Profile:      profile,
		Fields:       []identity.AttributeUpdate{{Name: "public", Value: identity.AttributeValue{Kind: identity.AttributeString, Scalar: identity.AttributeScalar{Kind: identity.AttributeString, String: "Visible"}}}, {Name: "count", Value: identity.AttributeValue{Kind: identity.AttributeInt64, Scalar: identity.AttributeScalar{Kind: identity.AttributeInt64, Int64: 9007199254740993}}}, {Name: "enabled", Value: identity.AttributeValue{Kind: identity.AttributeBool, Scalar: identity.AttributeScalar{Kind: identity.AttributeBool, Bool: false}}}},
	}}
	f.c.OrganizationFields = &organizationhttp.OrganizationFieldsConfig{Service: p, Profile: profile}
	return p
}

const organizationFieldsCreateBody = `{"name":"Native organization","slug":"native-org","schemaVersion":3,"fields":[{"name":"count","kind":"int64","value":"0"},{"name":"enabled","kind":"bool","value":false}]}`
const organizationFieldsUpdateBody = `{"organizationID":"organization-a","organizationVersion":2,"name":"Native organization","slug":"native-org","schemaVersion":3,"fields":[{"name":"public","kind":"string","value":"Updated"}]}`

func TestOrganizationFieldsSelectedOriginalKeyAndSeparateView(t *testing.T) {
	f := newFixture(t)
	p := selectOrganizationFields(f)
	h := handler(t, f)
	w := serve(t, h, request(f, "/v1/organization/create", organizationFieldsCreateBody, true))
	originalKey, _ := identity.NewIdempotencyKey([]byte("original-key"))
	wantKey, _ := originalKey.Digest([32]byte{4})
	actualKey, keyErr := p.create.IdempotencyKey.Digest([32]byte{4})
	var created organizationhttp.MutationResponse
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &created) != nil || !created.Committed || created.Recovery.SchemaID != "organization-fields" || p.create.Validate() != nil || p.create.SchemaVersion != 3 || len(p.create.Fields) != 2 || p.create.Fields[0].Value.Scalar.Int64 != 0 || p.create.Fields[1].Value.Scalar.Bool || p.native.network != "198.51.100.7" || f.port.lastCreate.Name != "" || keyErr != nil || actualKey != wantKey {
		t.Fatal("selected original-key create was not preserved", w.Code, w.Body.String())
	}
	w = serve(t, h, request(f, "/v1/organization/update", organizationFieldsUpdateBody, true))
	if w.Code != 200 || p.update.Validate() != nil || p.update.OrganizationVersion != 2 || len(p.update.Fields) != 1 || p.calls != 2 {
		t.Fatal("selected field-only update was not delegated", w.Code, w.Body.String())
	}
	w = serve(t, h, request(f, "/v1/organization/get?organizationID=organization-a&view=fields", "", false))
	want := `{"organization":{"id":"organization-a","name":"Native organization","slug":"native-org","version":2},"schema":{"id":"organization-extra","version":3},"fields":[{"name":"public","kind":"string","value":"Visible"},{"name":"count","kind":"int64","value":"9007199254740993"},{"name":"enabled","kind":"bool","value":false}]}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != want || p.calls != 3 || p.native.lastRead.OrganizationID != "organization-a" {
		t.Fatal("selected field projection changed typed values or fabricated membership", w.Code, w.Body.String())
	}
	w = serve(t, h, request(f, "/v1/organization/get?organizationID=organization-a", "", false))
	wantDefault := `{"organization":{"id":"organization-a","name":"Native organization","slug":"native-org","version":3},"membership":{"userID":"user-a","role":"owner","version":1}}`
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != wantDefault || p.calls != 3 {
		t.Fatal("default get changed", w.Code, w.Body.String())
	}
	w = serve(t, h, request(f, "/v1/organization/create", `{"name":"Native organization","slug":"native-org"}`, true))
	if w.Code != 200 || p.calls != 3 {
		t.Fatal("raw create changed", w.Code, w.Body.String())
	}
}

func TestOrganizationFieldsStrictInputAndUnselectedCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		selected   bool
	}{
		{"unselected", organizationFieldsCreateBody, false},
		{"missing-version", `{"name":"Name","slug":"slug","fields":[]}`, true},
		{"wrong-version", `{"name":"Name","slug":"slug","schemaVersion":2,"fields":[]}`, true},
		{"null", `{"name":"Name","slug":"slug","schemaVersion":3,"fields":null}`, true},
		{"numeric-int64", `{"name":"Name","slug":"slug","schemaVersion":3,"fields":[{"name":"count","kind":"int64","value":1}]}`, true},
		{"noncanonical-int64", `{"name":"Name","slug":"slug","schemaVersion":3,"fields":[{"name":"count","kind":"int64","value":"01"}]}`, true},
		{"duplicate", `{"name":"Name","slug":"slug","schemaVersion":3,"fields":[{"name":"a","kind":"bool","value":false},{"name":"a","kind":"bool","value":true}]}`, true},
		{"unsupported", `{"name":"Name","slug":"slug","schemaVersion":3,"fields":[{"name":"a","kind":"string-list","value":[]}]}`, true},
		{"extra-arm", `{"name":"Name","slug":"slug","schemaVersion":3,"fields":[{"name":"a","kind":"string","value":"a","bool":true}]}`, true},
		{"caller-schema", `{"name":"Name","slug":"slug","schemaVersion":3,"fields":[],"schemaID":"other"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			var p *organizationFieldsPort
			if tc.selected {
				p = selectOrganizationFields(f)
			}
			w := serve(t, handler(t, f), request(f, "/v1/organization/create", tc.body, true))
			if w.Code != 400 || f.port.calls != 0 || p != nil && p.calls != 0 || f.reads.Load() != 0 {
				t.Fatal("malformed field intent reached authority", w.Code, w.Body.String())
			}
		})
	}
	for _, selected := range []bool{false, true} {
		f := newFixture(t)
		if selected {
			selectOrganizationFields(f)
		}
		if !selected {
			w := serve(t, handler(t, f), request(f, "/v1/organization/get?organizationID=organization-a&view=fields", "", false))
			if w.Code != 400 {
				t.Fatal("unselected field view accepted", w.Code)
			}
		}
		for _, query := range []string{"view=other", "view=", "view=fields&view=fields", "view=fields&actorID=someone"} {
			w := serve(t, handler(t, f), request(f, "/v1/organization/get?organizationID=organization-a&"+query, "", false))
			if w.Code != 400 {
				t.Fatal("unsupported field view accepted", selected, query, w.Code)
			}
		}
	}
}

func TestOrganizationFieldsSelectedScalarAndEnvelopeBounds(t *testing.T) {
	for _, count := range []int{16, 17} {
		f := newFixture(t)
		p := selectOrganizationFields(f)
		f.c.Network.Limits.MaximumFields, f.c.Network.Limits.MaximumBodyBytes, f.c.Network.Limits.MaximumDecodedBytes = 128, 65536, 65536
		fields := make([]map[string]any, 0, count)
		for i := 0; i < count; i++ {
			fields = append(fields, map[string]any{"name": fmt.Sprintf("field%d", i), "kind": "int64", "value": "9223372036854775807"})
		}
		body, err := json.Marshal(map[string]any{"name": "Name", "slug": "slug", "schemaVersion": 3, "fields": fields})
		if err != nil {
			t.Fatal(err)
		}
		w := serve(t, handler(t, f), request(f, "/v1/organization/create", string(body), true))
		if count == 16 && (w.Code != 200 || len(p.create.Fields) != 16) || count == 17 && (w.Code != 400 || p.calls != 0) {
			t.Fatal("field count was truncated or unbounded", count, w.Code)
		}
	}
	for _, tc := range []struct {
		name, value string
		count       int
		want        int
	}{
		{"max-string", strings.Repeat("a", 4096), 1, 200},
		{"long-string", strings.Repeat("a", 4097), 1, 400},
		{"envelope", strings.Repeat("a", 4096), 2, 400},
		{"nul", "a\x00b", 1, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			selectOrganizationFields(f)
			f.c.Network.Limits.MaximumBodyBytes, f.c.Network.Limits.MaximumDecodedBytes = 65536, 65536
			fields := []map[string]any{}
			for i := 0; i < tc.count; i++ {
				fields = append(fields, map[string]any{"name": fmt.Sprintf("field%d", i), "kind": "string", "value": tc.value})
			}
			body, _ := json.Marshal(map[string]any{"name": "Name", "slug": "slug", "schemaVersion": 3, "fields": fields})
			w := serve(t, handler(t, f), request(f, "/v1/organization/create", string(body), true))
			if w.Code != tc.want {
				t.Fatal("wrong scalar/complete-envelope bound", w.Code, tc.want)
			}
		})
	}
}

func TestOrganizationFieldsPreservesNativeDenialAndUnknownRecovery(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		outcome  identity.CommitOutcome
		status   int
		recovery bool
	}{
		{"forbidden", organization.ErrForbidden, identity.CommitOutcomeInvalid, 403, false},
		{"conflict", organization.ErrConflict, identity.CommitOutcomeInvalid, 409, false},
		{"unknown", organization.ErrUnavailable, identity.CommitOutcomeUnknown, 503, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			p := selectOrganizationFields(f)
			p.native.err, p.native.outcome = tc.err, tc.outcome
			// Pre-admission denials have no original command correlation.
			if !tc.recovery {
				p.change = func(out *organization.StoreResult) { out.Receipt = identity.CommandResult{} }
			}
			w := serve(t, handler(t, f), request(f, "/v1/organization/update", organizationFieldsUpdateBody, true))
			var result organizationhttp.MutationResponse
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Committed || (result.Recovery != nil) != tc.recovery || tc.recovery && result.Recovery.SchemaID != "organization-fields" {
				t.Fatal("native outcome/recovery changed", w.Code, w.Body.String())
			}
			w = serve(t, handler(t, f), request(f, "/v1/organization/get?organizationID=organization-a&view=fields", "", false))
			if w.Code == 200 || strings.Contains(w.Body.String(), "Visible") {
				t.Fatal("native read denial disclosed values", w.Code)
			}
		})
	}
}

func TestOrganizationFieldsOmissionAndConfigurationSnapshot(t *testing.T) {
	f := newFixture(t)
	p := selectOrganizationFields(f)
	h := handler(t, f)
	// Construction snapshots structural configuration, not a mutable deployment pointer.
	f.c.OrganizationFields.Profile.SchemaVersion++
	p.view.Fields = nil
	w := serve(t, h, request(f, "/v1/organization/get?organizationID=organization-a&view=fields", "", false))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"fields":[]`) || strings.Contains(w.Body.String(), "Visible") {
		t.Fatal("redacted omission changed", w.Code, w.Body.String())
	}
	p.view.Profile = organization.OrganizationFieldsProfile{}
	w = serve(t, h, request(f, "/v1/organization/get?organizationID=organization-a&view=fields", "", false))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"schema":null,"fields":[]`) {
		t.Fatal("legacy absence became default fields", w.Code, w.Body.String())
	}
}

func TestOrganizationFieldsRejectsIncompleteSelection(t *testing.T) {
	for _, change := range []func(*organizationhttp.OrganizationFieldsConfig){
		func(c *organizationhttp.OrganizationFieldsConfig) { c.Service = nil },
		func(c *organizationhttp.OrganizationFieldsConfig) { c.Service = (*organizationFieldsPort)(nil) },
		func(c *organizationhttp.OrganizationFieldsConfig) { c.Profile.Fingerprint = [32]byte{} },
		func(c *organizationhttp.OrganizationFieldsConfig) {
			c.Profile = organization.OrganizationFieldsProfile{}
		},
	} {
		f := newFixture(t)
		selectOrganizationFields(f)
		change(f.c.OrganizationFields)
		if _, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, Get: true}); err == nil || f.reads.Load() != 0 {
			t.Fatal("incomplete selection exposed a feature")
		}
	}
}

func TestOrganizationFieldsValidateNativeProjectionAndSelectedReceipt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*organizationFieldsPort)
	}{
		{"schema", func(p *organizationFieldsPort) { p.view.Profile.SchemaVersion++ }},
		{"tenant", func(p *organizationFieldsPort) { p.view.Organization.TenantID = "other" }},
		{"inactive", func(p *organizationFieldsPort) { p.view.Organization.Active = false }},
		{"inactive-arm", func(p *organizationFieldsPort) { p.view.Fields[0].Value.Scalar.Bool = true }},
		{"duplicate", func(p *organizationFieldsPort) { p.view.Fields = append(p.view.Fields, p.view.Fields[0]) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			p := selectOrganizationFields(f)
			tc.change(p)
			w := serve(t, handler(t, f), request(f, "/v1/organization/get?organizationID=organization-a&view=fields", "", false))
			if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "Visible") {
				t.Fatal("invalid native projection disclosed", w.Code, w.Body.String())
			}
		})
	}
	t.Run("raw-receipt", func(t *testing.T) {
		f := newFixture(t)
		p := selectOrganizationFields(f)
		p.change = func(out *organization.StoreResult) {
			out.Receipt.Binding.SchemaID = organization.Create.Descriptor().SchemaID
			out.Receipt.Feature.Operation = organization.Create.Descriptor()
		}
		w := serve(t, handler(t, f), request(f, "/v1/organization/create", organizationFieldsCreateBody, true))
		if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "commandID") {
			t.Fatal("wrong schema receipt disclosed", w.Code, w.Body.String())
		}
	})
}

func TestOrganizationFieldsSelectedWireDescribesActualTypedRequestAndResponse(t *testing.T) {
	f := newFixture(t)
	selectOrganizationFields(f)
	feature, err := organizationhttp.NewFeature(organizationhttp.FeatureConfig{Config: f.c, Create: true, Update: true, Get: true})
	if err != nil {
		t.Fatal(err)
	}
	h, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Organization fields", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ path, body string }{
		{"/v1/organization/create", organizationFieldsCreateBody},
		{"/v1/organization/create", `{"name":"Native organization","slug":"native-org"}`},
		{"/v1/organization/update", organizationFieldsUpdateBody},
	} {
		r := request(f, tc.path, tc.body, true)
		w := serve(t, h, r)
		if w.Code != 200 || !requestConforms(t, doc.JSON(), r.URL.Path, tc.body) {
			t.Fatal("wire does not describe accepted selected and raw create", w.Code, w.Body.String())
		}
		assertWireResponse(t, doc.JSON(), r, w)
	}
	r := request(f, "/v1/organization/get?organizationID=organization-a&view=fields", "", false)
	w := serve(t, h, r)
	assertWireResponse(t, doc.JSON(), r, w)
	if !strings.Contains(string(doc.JSON()), `"view"`) {
		t.Fatal("field view selector missing")
	}
}
