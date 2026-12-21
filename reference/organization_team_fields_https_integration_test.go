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
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationTeamFieldsHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationTeamFields: &referenceOrganizationTeamFieldsFixture{}, postgresBaseline: true})
}

// Reuse the ordinary field declarations/redaction callback, with an explicit
// TEAM schema and the existing team action owner. Signup/session custody stays
// in the canonical fixture; no member or bearer is inserted by this witness.
type referenceOrganizationTeamFieldsFixture struct {
	referenceOrganizationFieldsFixture
}

type referenceOrganizationTeamFieldsPolicy struct {
	fixture *referenceOrganizationTeamFieldsFixture
}

func (p *referenceOrganizationTeamFieldsPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	field, _ := c.Request.Resource.Attributes["identity.field"].String()
	schema, _ := c.Request.Resource.Attributes["identity.schema.id"].String()
	version, _ := c.Request.Resource.Attributes["identity.schema.version"].Int()
	write := c.Request.Action == authorization.Action(organization.CreateTeam) || c.Request.Action == authorization.Action(organization.UpdateTeam)
	read := c.Request.Action == authorization.Action(organization.GetTeam)
	if c.Request.Resource.Type == "organization" && (write && field == "protected" && p.fixture.denyWrite.Load() || read && schema == "reference-team-fields" && version == 1 && p.fixture.denyRead.Load()) {
		return authorization.Decision{Outcome: authorization.Deny, Revision: c.PolicyRevision}, nil
	}
	return (referenceOrganizationTeamsPolicy{}).Decide(ctx, c)
}

func (p *referenceOrganizationTeamFieldsFixture) configuration() *organization.TeamFieldsConfig {
	declared := p.referenceOrganizationFieldsFixture.configuration()
	declared.Schema.ID = "reference-team-fields"
	team := organization.TeamFieldsConfig(*declared)
	return &team
}

func referenceTeamFieldsID(t *testing.T) organization.ID {
	t.Helper()
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	return organization.ID(id)
}

func installReferenceTeamFieldsHistory(t *testing.T, ctx context.Context, stores reference.StoreSet, features reference.FeatureSet, key string, want int) {
	t.Helper()
	request := applyRequest(t, ctx, stores, []reference.ModuleID{"organization/postgres"})
	if len(request.Plan.Steps) != want {
		t.Fatal("selected history rewrote an installed prefix", len(request.Plan.Steps), want)
	}
	request.CommandID = commandIDForReference(t)
	var err error
	request.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	if out, err := stores.ReferenceMigrationApply(ctx, request); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("apply selected native history", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize selected native history", err)
	}
}

func (p *referenceOrganizationTeamFieldsFixture) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, ordinary reference.FeatureSet, cookies []*http.Cookie, csrf string) {
	t.Helper()
	sessions, err := ordinary.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	if selected, err := ordinary.OrganizationTeamFields(); err == nil || selected != nil {
		t.Fatal("ordinary graph implicitly selected typed team fields")
	}

	// Install the existing ordinary team owner first, and create real legacy
	// state before either optional field table exists.
	org, transport := *c.Organization, *c.HTTPOrganization
	org.Core.Teams = organization.TeamConfig{Version: 1, MaximumTeams: 10, MaximumMembers: 100, LifecycleVersion: 1}
	transport.TeamCreate, transport.TeamUpdate, transport.TeamList = true, true, true
	org.ConfigurationID = "reference-team-fields-raw-v1"
	c.Organization, c.HTTPOrganization = &org, &transport
	rawStores, rawFeatures := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	installReferenceTeamFieldsHistory(t, ctx, rawStores, rawFeatures, "reference-team-fields-base-history", 4)
	raw, err := rawFeatures.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	createdOrg, err := raw.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "team-fields-org"), Name: "Team fields", Slug: "team-fields", CorrelationID: "team-fields-org"}, "127.0.0.1")
	if err != nil || createdOrg.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine ordinary organization setup", err)
	}
	orgID, legacyID := createdOrg.OrganizationID, referenceTeamFieldsID(t)
	legacy, err := raw.CreateTeam(ctx, organization.CreateTeamOperationRequest{Authentication: owner.auth, IdempotencyKey: teamCRUDKey(t, "team-fields-legacy"), OrganizationID: orgID, TeamID: legacyID, OrganizationVersion: 1, Name: "Legacy", CorrelationID: "team-fields-legacy"}, "127.0.0.1")
	if err != nil || legacy.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("ordinary team without field storage", err)
	}

	org.TeamFields = p.configuration()
	org.ConfigurationID = "reference-team-fields-selected-v1"
	transport.TeamFields = true
	stores, features := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected typed TEAM profile initialized before optional field history")
	}
	installReferenceTeamFieldsHistory(t, ctx, stores, features, "reference-team-fields-optional-history", 1)
	fields, err := features.OrganizationTeamFields()
	if err != nil {
		t.Fatal(err)
	}
	readRequest := organization.TeamReadRequest{Authentication: owner.auth, OrganizationID: orgID, TeamID: legacyID, CorrelationID: "team-fields-read"}
	view, err := fields.GetTeamFields(ctx, readRequest)
	if err != nil || view.Profile != (organization.TeamFieldsProfile{}) || len(view.Fields) != 0 || view.Team.ID != legacyID || view.Team.Version != 1 || view.Organization.Version != 2 {
		t.Fatal("legacy team gained read defaults or lost epochs", err)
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
			t.Fatal("selected team fields HTTPS", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 32769))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 32768 || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 || bytes.Contains(wire, []byte(owner.auth.Bearer.Token())) {
			t.Fatal("team fields response lost bounded no-store custody")
		}
		if response.StatusCode != want {
			t.Fatalf("%s: HTTP%d, want%d: %s", path, response.StatusCode, want, wire)
		}
		return wire
	}
	teamID := referenceTeamFieldsID(t)
	createBody := fmt.Sprintf(`{"organizationID":%q,"teamID":%q,"organizationVersion":2,"name":"Engineering","schemaVersion":1,"fields":[{"name":"label","kind":"string","value":"Engineering"},{"name":"enabled","kind":"bool","value":false},{"name":"private","kind":"string","value":"Private metadata"},{"name":"hidden","kind":"string","value":"Never output"}]}`, orgID, teamID)
	var created, replayed organizationhttp.MutationResponse
	if json.Unmarshal(call(http.MethodPost, "/v1/organization/team/create", createBody, "reference-team-fields-create", http.StatusOK), &created) != nil || !created.Committed || created.Recovery == nil || created.Recovery.SchemaID != "organization-team-fields" || created.BeforeVersion != 2 || created.AfterVersion != 3 {
		t.Fatal("selected create lost original native receipt")
	}
	if json.Unmarshal(call(http.MethodPost, "/v1/organization/team/create", createBody, "reference-team-fields-create", http.StatusOK), &replayed) != nil || replayed.CommandID != created.CommandID || replayed.AfterVersion != 3 {
		t.Fatal("exact typed team create retry changed original")
	}
	readRequest.TeamID = teamID
	assertFields := func(label string, orgVersion, teamVersion uint64, personal bool) {
		t.Helper()
		view, err := fields.GetTeamFields(ctx, readRequest)
		if err != nil || view.Profile.SchemaID != "reference-team-fields" || view.Profile.SchemaVersion != 1 || view.Organization.Version != orgVersion || view.Team.Version != teamVersion || view.Team.Name != "Engineering" {
			t.Fatal("guarded typed team view lost native scope/schema/epochs", err)
		}
		values := map[string]identity.AttributeValue{}
		for _, field := range view.Fields {
			values[field.Name] = field.Value
		}
		want := 3
		if personal {
			want++
		}
		if len(values) != want || values["label"].Scalar.String != label || values["enabled"].Kind != identity.AttributeBool || values["enabled"].Scalar.Bool || values["counter"].Kind != identity.AttributeInt64 || values["counter"].Scalar.Int64 != 0 || (values["private"].Kind != "") != personal || values["hidden"].Kind != "" {
			t.Fatal("typed defaults/presence/output permission/redaction changed")
		}
	}
	assertFields("Engineering", 3, 1, false)
	updateBody := fmt.Sprintf(`{"organizationID":%q,"teamID":%q,"organizationVersion":3,"teamVersion":1,"name":"Engineering","schemaVersion":1,"fields":[{"name":"label","kind":"string","value":"Platform"}]}`, orgID, teamID)
	var updated, repeated organizationhttp.MutationResponse
	if json.Unmarshal(call(http.MethodPost, "/v1/organization/team/update", updateBody, "reference-team-fields-update", http.StatusOK), &updated) != nil || !updated.Committed || updated.BeforeVersion != 3 || updated.AfterVersion != 4 {
		t.Fatal("actual field-only team update lost atomic successor")
	}
	if json.Unmarshal(call(http.MethodPost, "/v1/organization/team/update", updateBody, "reference-team-fields-update", http.StatusOK), &repeated) != nil || repeated.CommandID != updated.CommandID || repeated.AfterVersion != 4 {
		t.Fatal("exact field-only retry did not recover original")
	}
	call(http.MethodPost, "/v1/organization/team/update", strings.Replace(updateBody, "Platform", "Other", 1), "reference-team-fields-update", http.StatusConflict)
	assertFields("Platform", 4, 2, false)
	currentBody := strings.Replace(strings.Replace(updateBody, `"organizationVersion":3`, `"organizationVersion":4`, 1), `"teamVersion":1`, `"teamVersion":2`, 1)
	call(http.MethodPost, "/v1/organization/team/update", currentBody, "reference-team-fields-noop", http.StatusConflict)
	p.denyWrite.Store(true)
	call(http.MethodPost, "/v1/organization/team/update", strings.Replace(currentBody, `"label"`, `"protected"`, 1), "reference-team-fields-write-denied", http.StatusForbidden)
	p.denyWrite.Store(false)
	call(http.MethodPost, "/v1/organization/team/update", strings.Replace(currentBody, `"label"`, `"blocked"`, 1), "reference-team-fields-input-denied", http.StatusForbidden)
	p.denyRead.Store(true)
	if view, err := fields.GetTeamFields(ctx, readRequest); !errors.Is(err, organization.ErrForbidden) || len(view.Fields) != 0 {
		t.Fatal("schema-level team read denial disclosed values", err)
	}
	p.denyRead.Store(false)
	p.showPrivate.Store(true)
	assertFields("Platform", 4, 2, true)
	plainID := referenceTeamFieldsID(t)
	plainBody := fmt.Sprintf(`{"organizationID":%q,"teamID":%q,"organizationVersion":4,"name":"Default raw"}`, orgID, plainID)
	call(http.MethodPost, "/v1/organization/team/create", plainBody, "reference-team-fields-default-raw", http.StatusOK)
	list := call(http.MethodGet, fmt.Sprintf("/v1/organization/team/list?organizationID=%s&limit=10", orgID), "", "", http.StatusOK)
	if bytes.Contains(list, []byte(`"fields"`)) || !bytes.Contains(list, []byte(`"teams"`)) || !bytes.Contains(list, []byte(plainID)) {
		t.Fatal("default team list acquired fields or lost raw team")
	}
	assertFields("Platform", 5, 2, true)
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	var unavailable identity.UnavailableError
	if _, err := fields.GetTeamFields(ctx, readRequest); !errors.As(err, &unavailable) {
		t.Fatal("retained typed read survived actual graph close", err)
	}
}
