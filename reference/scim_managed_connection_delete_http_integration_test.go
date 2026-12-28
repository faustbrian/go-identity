//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-organization"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestReferencePostgresSCIMManagedConnectionDeleteHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedRead: true,
		scimManagedCreate: true, scimManagedConnectionDelete: true,
		scimManagedUsersList: true, scimManagedUsersGet: true, scimManagedUsersCreate: true,
	})
}

type referenceManagedConnectionDeletePolicy struct {
	base *referenceManagedReadPolicy
}

type referenceSCIMFinalizationJourney struct {
	configure func(*testing.T, *reference.StoreConfiguration, reference.ReferenceDependencies, string)
	providers func(*testing.T, context.Context, reference.StoreConfiguration, referenceDirectorySCIMSource, organizationTestHuman) [2]string
	ssoProof  func(*testing.T, context.Context, reference.StoreConfiguration, referenceDirectorySCIMSource, organizationTestHuman, scimpg.ConnectionDeletionBulkScope) identity.LifecycleAcknowledgementV1
	finish    func(*testing.T, context.Context, reference.StoreConfiguration, referenceDirectorySCIMSource, organizationTestHuman, scimpg.ConnectionDeletionBulkScope, *scimpg.ManagedConnectionService, uint64, reference.FeatureSet, []byte, func() []byte)
	bind      referenceDirectorySCIMStartBinding
	// transport is the graph's own TLS client, base URL and origin, with its
	// delivery workers and captured messages, for a finish that continues
	// over HTTPS.
	transport referenceSCIMFinalizationTransport
	deps      reference.ReferenceDependencies
	// organizationLifecycle reports that configure selected the
	// organization lifecycle and deletion with their password proofs.
	organizationLifecycle bool
	// organizationDeleted reports that finish deleted the organization and
	// with it every connection.
	organizationDeleted bool
	// organizationHeld reports that finish closed the deletion as
	// archived-held, every connection admitted but none deleted.
	organizationHeld bool
}

type referenceSCIMFinalizationTransport struct {
	client       *http.Client
	base, origin string
	workers      reference.WorkerSet
	messages     <-chan string
}

func (p *referenceManagedConnectionDeletePolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	switch d.Request.Action {
	case "identity.scim.connection-delete", "identity.scim.connection-delete.recover":
		p.base.mu.RLock()
		actor := p.base.actor
		p.base.mu.RUnlock()
		actorResource := d.Request.Resource.Type == "identity.user" && d.Request.Resource.ID == authorization.ResourceID(actor)
		admissionResource := d.Request.Action == "identity.scim.connection-delete" &&
			d.Request.Resource.Type == "identity.request-admission" && d.Request.Resource.ID == "identity.scim.connection-delete"
		allowed := d.PolicyRevision == 9 && d.Request.Tenant == otpTenant &&
			d.Request.Subject.Kind == authorization.SubjectUser && d.Request.Subject.ID == authorization.SubjectID(actor) &&
			(actorResource || admissionResource)
		outcome := authorization.Deny
		if allowed {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
	default:
		return p.base.Decide(ctx, d)
	}
}

func configureReferenceSCIMManagedConnectionDelete(t *testing.T, c *reference.StoreConfiguration, source referenceDirectorySCIMSource, origin string) {
	t.Helper()
	if c.HTTPManagedSCIMCreate == nil || c.HTTPManagedSCIMRead == nil {
		t.Fatal("connection deletion acceptance requires independent managed Create and read owners")
	}
	policy := &referenceManagedConnectionDeletePolicy{base: &referenceManagedReadPolicy{organization: source.config.Scope.OrganizationID}}
	c.HTTPManagedSCIMCreate.Deletion = &reference.ManagedSCIMConnectionDeleteConfiguration{
		TrustedOrigins: []identityhttp.Origin{identityhttp.Origin(origin)},
	}
	c.HTTPManagedSCIMCreate.Authorization = policy
	c.HTTPManagedSCIMRead.Authorization = policy
}

func proveReferenceSCIMManagedConnectionDeleteHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, document []byte, selected ...*referenceSCIMFinalizationJourney) {
	t.Helper()
	var finalization *referenceSCIMFinalizationJourney
	if len(selected) > 1 {
		t.Fatal("ambiguous connection deletion journey")
	}
	if len(selected) == 1 {
		finalization = selected[0]
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	policy := c.HTTPManagedSCIMCreate.Authorization.(*referenceManagedConnectionDeletePolicy)
	policy.base.mu.Lock()
	policy.base.actor = human.user
	policy.base.mu.Unlock()
	provisioning := c.HTTPManagedSCIMCreate.Provisioning
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{
		TenantID: otpTenant, PolicyNamespace: provisioning.AuthorityNamespace, SubjectID: authorization.SubjectID(provisioning.ActorID),
	}, time.Second); err != nil {
		t.Fatal("initialize actual managed provisioning authority", err)
	}
	sessionCookie, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil || len(cookies) == 0 || cookies[0].Name != sessionCookie.Name || csrf == "" {
		t.Fatal("connection deletion acceptance requires the original browser SESSION and synchronizer")
	}
	origin := string(c.HTTPManagedSCIMCreate.Deletion.TrustedOrigins[0])
	secrets := []string{human.auth.Bearer.Token(), cookies[0].Value, csrf}
	call := func(method, path, bearer string, body []byte, status int, changes ...func(*http.Request)) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		provisioningRequest := strings.HasPrefix(path, "/scim/v2/")
		if len(body) != 0 {
			media := "application/json"
			if provisioningRequest {
				media = "application/scim+json"
			}
			request.Header.Set("Content-Type", media)
		}
		for _, change := range changes {
			change(request)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("managed connection deletion TLS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
		closeErr := response.Body.Close()
		if response.StatusCode != status || readErr != nil || closeErr != nil || len(wire) > 1<<20 {
			t.Fatalf("managed connection deletion TLS %s: status %d, want %d; cleanup %v/%v", path, response.StatusCode, status, readErr, closeErr)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			response.Header.Get("Set-Cookie") != "" || (response.Header.Get("Location") != "") != (status == http.StatusCreated) ||
			(response.Header.Get("Content-Type") == "application/scim+json") != provisioningRequest {
			t.Fatal("connection deletion changed cache, browser-session, Location or media custody")
		}
		for _, secret := range secrets {
			if bytes.Contains(wire, []byte(secret)) || bytes.Contains(document, []byte(secret)) {
				t.Fatal("response or OpenAPI disclosed a retained credential")
			}
		}
		return wire
	}
	marshal := func(value any) []byte {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	type issuedConnection struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
		Bearer     string                         `json:"bearer"`
	}
	type userDocument struct {
		ID         string `json:"id"`
		UserName   string `json:"userName"`
		ExternalID string `json:"externalId"`
	}
	var created [2]issuedConnection
	var users [2]userDocument
	mappings := []scimhttp.ManagedMappingView{{Source: "userName", Target: provisioning.UserNameField, Writable: true}}
	provision := func(index int, name string) userDocument {
		t.Helper()
		externalID := name + "-external-id"
		input := marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": name, "externalId": externalID})
		var user userDocument
		if json.Unmarshal(call(http.MethodPost, "/scim/v2/Users", created[index].Bearer, input, http.StatusCreated), &user) != nil ||
			user.ID == "" || user.UserName != name || user.ExternalID != externalID {
			t.Fatal("TLS-issued managed bearer did not create an actual HTTPS User")
		}
		return user
	}
	readUser := func(index int, want userDocument, status int) {
		t.Helper()
		wire := call(http.MethodGet, "/scim/v2/Users/"+url.PathEscape(want.ID), created[index].Bearer, nil, status)
		if status == http.StatusOK {
			var got userDocument
			if json.Unmarshal(wire, &got) != nil || got != want {
				t.Fatal("usable provisioning bearer lost its original persisted User")
			}
		}
	}
	providers := [2]string{"reference-delete-target", "reference-delete-sibling"}
	if finalization != nil {
		providers = finalization.providers(t, ctx, c, source, human)
	}
	for index, provider := range providers {
		input := marshal(map[string]any{"organizationID": source.config.Scope.OrganizationID, "providerID": provider, "mappings": mappings})
		wire := call(http.MethodPost, "/v1/scim/connection-create", human.auth.Bearer.Token(), input, http.StatusOK, func(r *http.Request) {
			r.Header.Set("Idempotency-Key", "reference-managed-connection-delete-"+provider)
		})
		if json.Unmarshal(wire, &created[index]) != nil || created[index].Bearer == "" || created[index].Connection.ConnectionID == "" ||
			created[index].Connection.TenantID != otpTenant || created[index].Connection.OrganizationID != source.config.Scope.OrganizationID ||
			created[index].Connection.ProviderID != scim.ProviderID(provider) || created[index].Connection.Version != 1 ||
			created[index].Connection.DeprovisionPolicy != "remove-membership" || !reflect.DeepEqual(created[index].Connection.Mappings, mappings) {
			t.Fatal("TLS Create did not return the exact managed connection and its original bearer")
		}
		secrets = append(secrets, created[index].Bearer)
		users[index] = provision(index, provider+"-fresh")
		readUser(index, users[index], http.StatusOK)
	}
	if created[0].Connection.ConnectionID == created[1].Connection.ConnectionID || created[0].Bearer == created[1].Bearer {
		t.Fatal("target and sibling share connection or credential identity")
	}
	bulkPreparations := prepareReferenceSCIMBulkPreparations(t, ctx, c, source,
		[2]scimhttp.ManagedConnectionView{created[0].Connection, created[1].Connection},
		[2]string{created[0].Bearer, created[1].Bearer})
	bulkCustody := bulkPreparations.custody(t, ctx, source)
	readConnections := func(targetVersion uint64) {
		t.Helper()
		for index, issued := range created {
			want := issued.Connection
			if index == 0 {
				want.Version = targetVersion
			}
			wire := call(http.MethodGet, "/v1/scim/connection-get?connectionID="+string(want.ConnectionID), human.auth.Bearer.Token(), nil, http.StatusOK)
			var got scimhttp.ManagedConnectionView
			var fields map[string]json.RawMessage
			if json.Unmarshal(wire, &got) != nil || !reflect.DeepEqual(got, want) || json.Unmarshal(wire, &fields) != nil || len(fields) != 7 {
				t.Fatal("independent administrator Get lost exact redacted connection metadata")
			}
		}
	}
	preserved := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'identity',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u WHERE tenant_id=$1),
 'attributes',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM identity.user_attributes a WHERE tenant_id=$1),
 'resources',(SELECT jsonb_agg(to_jsonb(u) ORDER BY connection_id,resource_id) FROM scim.users u WHERE tenant_id=$1),
 'organizations',(SELECT jsonb_agg(to_jsonb(o) ORDER BY organization_id) FROM organization.organizations o WHERE tenant_id=$1),
 'memberships',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM organization.memberships m WHERE tenant_id=$1),
 'mappings',(SELECT jsonb_agg(to_jsonb(m) ORDER BY connection_id) FROM scim.managed_connections m WHERE tenant_id=$1),
 'credential',(SELECT jsonb_build_array(credential_id,encode(credential_digest,'hex'),encode(configuration_digest,'hex'),expires_at,authority_version,organization_credential_version) FROM scim.connections WHERE tenant_id=$1 AND connection_id=$2),
 'siblings',(SELECT jsonb_agg(to_jsonb(c) ORDER BY connection_id) FROM scim.connections c WHERE tenant_id=$1 AND connection_id<>$2))::text`,
			string(otpTenant), string(created[0].Connection.ConnectionID)).Scan(&state); err != nil {
			t.Fatal("observe original users, memberships, mappings and unrelated connections", err)
		}
		return state
	}
	connectionState := func() string {
		t.Helper()
		var state string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'connection',(SELECT to_jsonb(c) FROM scim.connections c WHERE tenant_id=$1 AND connection_id=$2),
 'cascades',(SELECT jsonb_agg(to_jsonb(d) ORDER BY cascade_id) FROM scim.connection_delete_cascades d WHERE tenant_id=$1))::text`,
			string(otpTenant), string(created[0].Connection.ConnectionID)).Scan(&state); err != nil {
			t.Fatal("observe actual connection and deletion admission state", err)
		}
		return state
	}
	const route = "/v1/scim/connection-delete"
	input := marshal(map[string]any{"connectionID": created[0].Connection.ConnectionID, "expectedVersion": uint64(1)})
	browser := func(r *http.Request) {
		r.AddCookie(cookies[0])
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
	}
	readConnections(1)
	before, beforeConnection := preserved(), connectionState()
	call(http.MethodPost, route, "", input, http.StatusUnauthorized, browser, func(r *http.Request) { r.Header.Del("Cookie") })
	call(http.MethodPost, route, "", input, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Del("X-CSRF-Token") })
	call(http.MethodPost, route, "", input, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", len(csrf))) })
	if preserved() != before || connectionState() != beforeConnection {
		t.Fatal("missing or incorrect synchronizer changed the original records or deletion state")
	}
	readUser(0, users[0], http.StatusOK)
	warmedUser := provision(0, "reference-delete-target-after-denied-csrf")
	readUser(0, warmedUser, http.StatusOK)
	before = preserved()
	call(http.MethodPost, route, "", input, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Del("Origin") })
	call(http.MethodPost, route, "", input, http.StatusForbidden, browser, func(r *http.Request) { r.Header.Set("Origin", "https://untrusted.example") })
	call(http.MethodPost, route, human.auth.Bearer.Token(), input, http.StatusBadRequest, browser)
	call(http.MethodPost, route, created[0].Bearer, input, http.StatusBadRequest, browser)
	call(http.MethodPost, route, "", input, http.StatusBadRequest, browser, func(r *http.Request) { r.Header.Set("Idempotency-Key", "not-accepted") })
	call(http.MethodPost, route+"?connectionID=not-authority", "", input, http.StatusBadRequest, browser)
	call(http.MethodPost, route, "", input, http.StatusUnauthorized, browser, func(r *http.Request) { r.AddCookie(cookies[0]) })
	unknown := marshal(map[string]any{"connectionID": created[0].Connection.ConnectionID, "expectedVersion": uint64(1), "organizationID": source.config.Scope.OrganizationID})
	call(http.MethodPost, route, "", unknown, http.StatusBadRequest, browser)
	wrongVersion := marshal(map[string]any{"connectionID": created[0].Connection.ConnectionID, "expectedVersion": uint64(2)})
	call(http.MethodPost, route, "", wrongVersion, http.StatusConflict, browser)
	policy.base.denyWrite.Store(true)
	call(http.MethodPost, route, "", input, http.StatusForbidden, browser)
	policy.base.denyWrite.Store(false)
	readConnections(1)
	readUser(0, warmedUser, http.StatusOK)
	readUser(1, users[1], http.StatusOK)
	if preserved() != before || connectionState() != beforeConnection {
		t.Fatal("denied browser deletion changed records, credentials, connection version or cascade state")
	}
	toolkitWire := proveReferenceSCIMManagedConnectionDeleteToolkit(t, ctx, client, base, origin, human, created[0].Connection, sessionCookie)
	deletedWire := call(http.MethodPost, route, "", input, http.StatusOK, browser)
	if toolkitWire != nil && !bytes.Equal(toolkitWire, deletedWire) {
		t.Fatal("native original deletion repeat changed the external consumer's pending cascade bytes")
	}
	var result struct {
		Deletion struct {
			LocalAuthorityDenied bool `json:"localAuthorityDenied"`
			Cascade              struct {
				CascadeID           string            `json:"cascadeID"`
				Generation          uint64            `json:"generation"`
				Status              string            `json:"status"`
				ExternalLimitations []json.RawMessage `json:"externalLimitations"`
			} `json:"cascade"`
		} `json:"deletion"`
	}
	var fields, deletionFields, cascadeFields map[string]json.RawMessage
	if json.Unmarshal(deletedWire, &result) != nil || !result.Deletion.LocalAuthorityDenied || result.Deletion.Cascade.Generation != 1 ||
		result.Deletion.Cascade.Status != "deletion-pending" || result.Deletion.Cascade.ExternalLimitations == nil || len(result.Deletion.Cascade.ExternalLimitations) != 0 ||
		json.Unmarshal(deletedWire, &fields) != nil || len(fields) != 1 || json.Unmarshal(fields["deletion"], &deletionFields) != nil || len(deletionFields) != 2 ||
		json.Unmarshal(deletionFields["cascade"], &cascadeFields) != nil || len(cascadeFields) != 4 {
		t.Fatal("browser deletion did not return only exact redacted pending local-denial metadata")
	}
	if _, err := identity.ParseCascadeID(result.Deletion.Cascade.CascadeID); err != nil {
		t.Fatal("browser deletion did not return a native canonical cascade identity", err)
	}
	assertPending := func() {
		t.Helper()
		var version, state, cascade string
		var generation, cascades, commands, audits, events int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT c.version::text,c.state,d.cascade_id,d.generation,
 (SELECT count(*) FROM scim.connection_delete_cascades WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.commands WHERE purpose='identity.scim.connection-delete' AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings a JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c USING(command_id) WHERE c.purpose='identity.scim.connection-delete' AND c.state='committed')
 FROM scim.connections c JOIN scim.connection_delete_cascades d USING(tenant_id,organization_id,provider_id,connection_id)
 WHERE c.tenant_id=$1 AND c.connection_id=$2 AND d.state='pending'`, string(otpTenant), string(created[0].Connection.ConnectionID)).
			Scan(&version, &state, &cascade, &generation, &cascades, &commands, &audits, &events); err != nil || version != "2" || state != "deletion-pending" ||
			cascade != result.Deletion.Cascade.CascadeID || generation != 1 || cascades != 1 || commands != 1 || audits != 1 || events != 1 {
			t.Fatal("deletion or exact repeat lost the original committed pending cascade, command, audit or event", err)
		}
		if preserved() != before {
			t.Fatal("pending deletion changed users, memberships, mappings, credential custody or sibling connections")
		}
		if bulkPreparations.custody(t, ctx, source) != bulkCustody {
			t.Fatal("pending deletion changed the original terminal Bulk graph, Group projection or retained child effects")
		}
	}
	assertPending()
	admitted := connectionState()
	for range 2 {
		readUser(0, users[0], http.StatusUnauthorized)
		readUser(0, warmedUser, http.StatusUnauthorized)
		call(http.MethodGet, "/scim/v2/Users", created[0].Bearer, nil, http.StatusUnauthorized)
		blockedCreate := marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": "must-not-provision-after-deletion"})
		call(http.MethodPost, "/scim/v2/Users", created[0].Bearer, blockedCreate, http.StatusUnauthorized)
		readUser(1, users[1], http.StatusOK)
		readConnections(2)
		if replay := call(http.MethodPost, route, "", input, http.StatusOK, browser); !bytes.Equal(replay, deletedWire) {
			t.Fatal("exact valid browser repeat did not recover the identical original cascade response")
		}
		assertPending()
	}
	policy.base.denyWrite.Store(true)
	call(http.MethodPost, route, "", input, http.StatusForbidden, browser)
	policy.base.denyWrite.Store(false)
	call(http.MethodPost, route, "", wrongVersion, http.StatusConflict, browser)
	assertPending()
	if connectionState() != admitted {
		t.Fatal("denied or changed repeat replaced the original pending admission")
	}
	var metadata struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	if json.Unmarshal(document, &metadata) != nil || metadata.Paths[route]["post"].OperationID != "identity.scim.connection-delete" {
		t.Fatal("opted-in browser connection deletion is missing from the composed OpenAPI contract")
	}
	if metadata.Paths["/scim/v2/Bulk"] != nil {
		t.Fatal("native managed Group Bulk acceptance enabled an unselected public Bulk route")
	}
	for _, methods := range metadata.Paths {
		for _, operation := range methods {
			if operation.OperationID == "identity.scim.connection-delete.dispose-mappings" ||
				operation.OperationID == "identity.scim.connection-delete.dispose-external-ids" ||
				operation.OperationID == "identity.scim.connection-delete.dispose-bulk-preparations" {
				t.Fatal("native retention was exposed as a public HTTP operation")
			}
		}
	}
	target := created[0].Connection
	scope := scimpg.ConnectionDeletionBulkScope{
		Connection: scim.ConnectionScope{TenantID: target.TenantID, OrganizationID: target.OrganizationID,
			ProviderID: target.ProviderID, ProviderConnectionID: target.ConnectionID},
		CascadeID:  organization.CascadeID(result.Deletion.Cascade.CascadeID),
		Generation: result.Deletion.Cascade.Generation, AggregateVersion: target.Version + 1,
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT trigger_event_id FROM scim.connection_delete_cascades
 WHERE tenant_id=$1 AND connection_id=$2 AND cascade_id=$3 AND generation=$4 AND aggregate_version=$5 AND state='pending'`,
		string(otpTenant), string(target.ConnectionID), string(scope.CascadeID), scope.Generation, scope.AggregateVersion).Scan(&scope.TriggerEventID); err != nil {
		t.Fatal("read the trigger of the exact pending browser deletion", err)
	}
	type storedUser struct {
		externalID string
		resource   []byte
		metadata   string
	}
	stored := func(index int, user userDocument) storedUser {
		t.Helper()
		connection := created[index].Connection
		var row storedUser
		var live bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT external_id,resource,
 (to_jsonb(u)-'external_id'-'resource')::text,deleted_at IS NULL FROM scim.users u
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`,
			string(connection.TenantID), string(connection.OrganizationID), string(connection.ProviderID), string(connection.ConnectionID), user.ID).
			Scan(&row.externalID, &row.resource, &row.metadata, &live); err != nil || !live {
			t.Fatal("original scoped SCIM User must remain live", err)
		}
		return row
	}
	retainedState := func() string {
		t.Helper()
		var state map[string]json.RawMessage
		if err := json.Unmarshal([]byte(preserved()), &state); err != nil {
			t.Fatal("decode preserved identity and membership state", err)
		}
		delete(state, "mappings")
		var resources string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(
 CASE WHEN connection_id=$2 THEN to_jsonb(u)-'external_id'-'resource' ELSE to_jsonb(u) END
 ORDER BY connection_id,resource_id)::text FROM scim.users u WHERE tenant_id=$1`,
			string(otpTenant), string(target.ConnectionID)).Scan(&resources); err != nil {
			t.Fatal("snapshot all unrelated SCIM rows and target attribution metadata", err)
		}
		state["resources"] = json.RawMessage(resources)
		return string(marshal(state))
	}
	beforeRetention := retainedState()
	originalUsers := []userDocument{users[0], warmedUser, users[1]}
	originalRows := make([]storedUser, len(originalUsers))
	for index, user := range originalUsers {
		connectionIndex := 0
		if index == 2 {
			connectionIndex = 1
		}
		originalRows[index] = stored(connectionIndex, user)
		var resource scim.Resource
		if json.Unmarshal(originalRows[index].resource, &resource) != nil || resource.ID != user.ID ||
			resource.ExternalID != user.ExternalID || originalRows[index].externalID != user.ExternalID || user.ExternalID == "" {
			t.Fatal("persisted SCIM externalId must match the original nonempty HTTPS roundtrip")
		}
	}
	var disposition *scimpg.ManagedConnectionService
	var holdRevision uint64
	if finalization == nil {
		disposition, holdRevision = disposeReferenceSCIMMappingsAndExternalIDs(t, ctx, c, source, human, scope)
	} else {
		proof := finalization.ssoProof(t, ctx, c, source, human, scope)
		disposition, holdRevision = disposeReferenceSCIMMappingsAndExternalIDsWithSSOProof(t, ctx, c, source, human, scope, proof)
	}
	bulkPreparations.dispose(t, ctx, c, source, human, scope, disposition, holdRevision)
	for index, user := range originalUsers {
		connectionIndex := 0
		if index == 2 {
			connectionIndex = 1
		}
		got, original := stored(connectionIndex, user), originalRows[index]
		wantResource, wantExternalID := original.resource, original.externalID
		if connectionIndex == 0 {
			field := append([]byte(`"ExternalID":`), marshal(original.externalID)...)
			if bytes.Count(original.resource, field) != 1 {
				t.Fatal("original payload must contain exactly one externalId field")
			}
			wantResource = bytes.Replace(original.resource, field, []byte(`"ExternalID":""`), 1)
			wantExternalID = ""
		}
		if got.externalID != wantExternalID || !bytes.Equal(got.resource, wantResource) || got.metadata != original.metadata {
			t.Fatal("native disposition must clear only target externalId fields and preserve live User payload bytes, scope and row metadata")
		}
	}
	if retainedState() != beforeRetention {
		t.Fatal("native disposition changed identity, membership, organization, credential or sibling connection state")
	}
	assertDisposition := func(raw json.RawMessage, index int) {
		t.Helper()
		var got scimhttp.ManagedConnectionReadView
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &got) != nil || json.Unmarshal(raw, &fields) != nil {
			t.Fatal("retained SCIM projection is not administrative JSON")
		}
		want := created[index].Connection
		if index == 0 {
			want.Version = scope.AggregateVersion
			want.Mappings = []scimhttp.ManagedMappingView{}
			if !got.MappingsDisposed || !bytes.Equal(fields["mappingsDisposed"], []byte("true")) || len(fields) != 8 {
				t.Fatal("pending connection did not explicitly report disposed mappings")
			}
		} else if got.MappingsDisposed || len(fields) != 7 || fields["mappingsDisposed"] != nil {
			t.Fatal("unrelated live connection reported mapping disposition")
		}
		if !reflect.DeepEqual(got.ManagedConnectionView, want) {
			t.Fatal("mapping disposition changed connection scope, policy, version or unrelated mappings")
		}
	}
	for index, issued := range created {
		assertDisposition(call(http.MethodGet, "/v1/scim/connection-get?connectionID="+string(issued.Connection.ConnectionID),
			human.auth.Bearer.Token(), nil, http.StatusOK), index)
	}
	listPath := "/v1/scim/connection-list?" + (url.Values{"organizationID": {string(target.OrganizationID)}, "limit": {"20"}}).Encode()
	var page struct {
		Connections []json.RawMessage `json:"connections"`
	}
	if err := json.Unmarshal(call(http.MethodGet, listPath, human.auth.Bearer.Token(), nil, http.StatusOK), &page); err != nil {
		t.Fatal("decode administrator list after native mapping disposition", err)
	}
	var found [2]bool
	for _, raw := range page.Connections {
		var row struct {
			ID scim.ConnectionID `json:"connectionID"`
		}
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal("decode connection identity on retained listing", err)
		}
		for index, issued := range created {
			if row.ID == issued.Connection.ConnectionID {
				if found[index] {
					t.Fatal("administrator listing duplicated a connection")
				}
				assertDisposition(raw, index)
				found[index] = true
			}
		}
	}
	if !found[0] || !found[1] {
		t.Fatal("administrator listing lost the pending connection or its live sibling")
	}
	readUser(0, users[0], http.StatusUnauthorized)
	readUser(0, warmedUser, http.StatusUnauthorized)
	call(http.MethodGet, "/scim/v2/Users", created[0].Bearer, nil, http.StatusUnauthorized)
	blockedCreate := marshal(map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:User"}, "userName": "must-not-provision-after-disposition"})
	call(http.MethodPost, "/scim/v2/Users", created[0].Bearer, blockedCreate, http.StatusUnauthorized)
	readUser(1, users[1], http.StatusOK)
	if replay := call(http.MethodPost, route, "", input, http.StatusOK, browser); !bytes.Equal(replay, deletedWire) || connectionState() != admitted {
		t.Fatal("retention changed original browser deletion replay or finalized the pending connection")
	}
	if finalization != nil {
		finalization.finish(t, ctx, c, source, human, scope, disposition, holdRevision, features, deletedWire, func() []byte {
			return call(http.MethodPost, route, "", input, http.StatusOK, browser)
		})
		readUser(0, users[0], http.StatusUnauthorized)
		// Deleting the organization deleted the sibling too, and a held
		// deletion leaves it deletion-pending: either way its original
		// bearer no longer reads its User.
		sibling := http.StatusOK
		if finalization.organizationDeleted || finalization.organizationHeld {
			sibling = http.StatusUnauthorized
		}
		readUser(1, users[1], sibling)
	}
}
