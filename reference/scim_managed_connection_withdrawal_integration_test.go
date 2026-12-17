//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	scim "github.com/faustbrian/go-scim"
)

func TestReferencePostgresSCIMManagedConnectionWithdrawalHTTPS(t *testing.T) {
	for _, profile := range []string{"default-boundary", "membership-withdrawal"} {
		t.Run(profile, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, organization: true, scimManagedRead: true,
				scimManagedCreate: true, scimManagedUsersCreate: true, scimManagedUsersList: true, scimManagedUsersGet: true,
				scimManagedConnectionReconcile: true, scimManagedConnectionReconcileAcceptance: profile,
			})
		})
	}
}

type referenceManagedWithdrawalPolicy struct {
	base   *referenceManagedConnectionReconcilePolicy
	mu     sync.RWMutex
	target identity.UserID
}

func (p *referenceManagedWithdrawalPolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	switch d.Request.Action {
	case "identity.scim.connection-reconcile-apply", "identity.scim.connection-reconcile-apply.recover",
		"identity.scim.connection-reconcile.withdraw-membership", "identity.scim.connection-reconcile.withdraw-membership.recover":
		if ctx.Err() != nil || d.Validate() != nil {
			return authorization.Decision{}, authorization.ErrDecisionUnavailable
		}
		p.base.base.mu.RLock()
		actor := p.base.base.actor
		p.base.base.mu.RUnlock()
		p.mu.RLock()
		target := p.target
		p.mu.RUnlock()
		parent := d.Request.Action == "identity.scim.connection-reconcile-apply" || d.Request.Action == "identity.scim.connection-reconcile-apply.recover"
		resource := d.Request.Resource
		allowed := d.PolicyRevision == 9 && d.Request.Tenant == otpTenant && d.Request.Subject.Kind == authorization.SubjectUser && d.Request.Subject.ID == authorization.SubjectID(actor) && !p.base.deny.Load()
		if parent {
			allowed = allowed && ((resource.Type == "identity.user" && (resource.ID == authorization.ResourceID(actor) || resource.ID == authorization.ResourceID(target))) ||
				(resource.Type == "identity.request-admission" && resource.ID == "identity.scim.connection-reconcile-apply"))
		} else {
			allowed = allowed && target != "" && resource.Type == "identity.user" && resource.ID == authorization.ResourceID(target)
		}
		outcome := authorization.Deny
		if allowed {
			outcome = authorization.Allow
		}
		return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
	default:
		return p.base.Decide(ctx, d)
	}
}

func configureReferenceSCIMManagedConnectionWithdrawalAcceptance(t *testing.T, c *reference.StoreConfiguration, enabled bool) {
	t.Helper()
	selected := c.HTTPManagedSCIMConnectionReconcile
	if selected == nil || c.HTTPManagedSCIMCreate == nil || c.HTTPManagedSCIMRead == nil {
		t.Fatal("withdrawal acceptance requires existing reconciler/Create/read selection")
	}
	base, ok := selected.Native.Authorization.(*referenceManagedConnectionReconcilePolicy)
	if !ok {
		t.Fatal("withdrawal acceptance lost its exact ordinary administrator policy")
	}
	policy := &referenceManagedWithdrawalPolicy{base: base}
	selected.Native.Authorization = policy
	selected.MembershipWithdrawal = enabled
	c.HTTPManagedSCIMCreate.Authorization = policy
	c.HTTPManagedSCIMRead.Authorization = policy
}

func proveReferenceSCIMManagedConnectionWithdrawalHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource, document []byte, enabled bool) {
	t.Helper()
	selected := c.HTTPManagedSCIMConnectionReconcile
	if selected == nil || selected.MembershipWithdrawal != enabled {
		t.Fatal("Reference did not preserve the selected withdrawal profile")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	policy, ok := selected.Native.Authorization.(*referenceManagedWithdrawalPolicy)
	if !ok {
		t.Fatal("missing exact withdrawal acceptance policy")
	}
	policy.base.base.mu.Lock()
	policy.base.base.actor = human.user
	policy.base.base.mu.Unlock()
	provisioning := selected.Native.Provisioning
	if _, err = authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{TenantID: otpTenant, PolicyNamespace: provisioning.AuthorityNamespace, SubjectID: authorization.SubjectID(provisioning.ActorID)}, time.Second); err != nil {
		t.Fatal("initialize original native provisioning authority", err)
	}
	const route = "/v1/scim/connection-reconcile"
	secrets := []string{csrf, human.auth.Bearer.Token(), source.bearer.Token()}
	for _, cookie := range cookies {
		secrets = append(secrets, cookie.Value)
	}
	marshal := func(value any) []byte {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return wire
	}
	call := func(path, bearer, key string, input []byte, browser bool, want int) []byte {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(input))
		if err != nil {
			t.Fatal(err)
		}
		media := "application/json"
		if path == "/scim/v2/Users" {
			media = "application/scim+json"
		}
		request.Header.Set("Content-Type", media)
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if browser {
			if len(cookies) != 1 || csrf == "" {
				t.Fatal("withdrawal requires the registered original browser cookie and synchronizer")
			}
			request.AddCookie(cookies[0])
			request.Header.Set("Origin", string(selected.TrustedOrigins[0]))
			request.Header.Set("X-CSRF-Token", csrf)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("actual Reference withdrawal HTTPS request", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 65537))
		closeErr := response.Body.Close()
		if response.StatusCode != want || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || readErr != nil || closeErr != nil || len(wire) > 65536 {
			t.Fatalf("withdrawal HTTPS %s status=%d want=%d cleanup=%v/%v", path, response.StatusCode, want, readErr, closeErr)
		}
		if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("withdrawal changed browser session or response custody")
		}
		if path == route {
			for _, secret := range secrets {
				if secret != "" && (bytes.Contains(wire, []byte(secret)) || bytes.Contains(document, []byte(secret))) {
					t.Fatal("withdrawal result or document disclosed native/browser credentials")
				}
			}
		}
		return wire
	}
	var created struct {
		Connection scimhttp.ManagedConnectionView `json:"connection"`
		Bearer     string                         `json:"bearer"`
	}
	input := marshal(map[string]any{"organizationID": source.config.Scope.OrganizationID, "providerID": "reference-native-withdrawal", "mappings": []scimhttp.ManagedMappingView{{Source: "userName", Target: provisioning.UserNameField, Writable: true}}})
	if json.Unmarshal(call("/v1/scim/connection-create", human.auth.Bearer.Token(), "reference-withdrawal-create", input, false, http.StatusOK), &created) != nil || created.Bearer == "" || created.Connection.Version != 1 || created.Connection.ConnectionID == "" {
		t.Fatal("create actual managed withdrawal connection")
	}
	secrets = append(secrets, created.Bearer)
	userWire := call("/scim/v2/Users", created.Bearer, "", []byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"reference-withdrawal-target","active":true}`), false, http.StatusCreated)
	var resource struct {
		ID   string `json:"id"`
		Meta struct {
			Version string `json:"version"`
		} `json:"meta"`
	}
	if json.Unmarshal(userWire, &resource) != nil || resource.ID == "" || resource.Meta.Version == "" {
		t.Fatal("create actual active managed User with original strong version")
	}
	var target string
	if err = f.pool.Raw().QueryRow(ctx, `SELECT user_id FROM scim.users WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND connection_id=$4 AND resource_id=$5`, string(otpTenant), string(source.config.Scope.OrganizationID), string(created.Connection.ProviderID), string(created.Connection.ConnectionID), resource.ID).Scan(&target); err != nil {
		t.Fatal("resolve exact native target identity", err)
	}
	policy.mu.Lock()
	policy.target = identity.UserID(target)
	policy.mu.Unlock()
	authority, err := organizationpg.OrganizationAuthorityScope(otpTenant, source.config.Scope.OrganizationID, identity.UserID(target))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authority, time.Second); err != nil {
		t.Fatal("initialize initial isolated member authority", err)
	}
	if _, err = f.pool.Raw().Exec(ctx, `WITH member AS (
 INSERT INTO organization.memberships(tenant_id,organization_id,user_id,role,state,version,authorization_version) VALUES($1,$2,$3,'member','active',1,1) RETURNING tenant_id,organization_id
 ) UPDATE organization.organizations o SET member_count=member_count+1,version=version+1 FROM member m WHERE o.tenant_id=m.tenant_id AND o.organization_id=m.organization_id`, string(otpTenant), string(source.config.Scope.OrganizationID), target); err != nil {
		t.Fatal("establish initial member as in existing native deactivation fixture", err)
	}
	native := referenceManagedUsersNative(t, c, source, selected.Native)
	deactivated, err := native.ExecuteManagedAdmittedPatch(ctx, otpTenant, scim.Request{Operation: scim.UserPatch, Credential: authentication.NewBearerCredential(created.Bearer), ResourceID: resource.ID, IfMatch: scim.Version(resource.Meta.Version), ContentType: "application/scim+json", Body: []byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"replace","path":"active","value":false}]}`)}, func(ctx context.Context, client scim.ProtocolClient) *scim.Error {
		if ctx.Err() != nil || client.ID != provisioning.ActorID || client.TenantID != otpTenant {
			t.Error("native setup lost exact original provisioning principal")
			return scim.NewError(503, "")
		}
		return nil
	})
	var inactive struct {
		ID     string `json:"id"`
		Active *bool  `json:"active"`
	}
	if err != nil || deactivated.Status != http.StatusOK || json.Unmarshal(deactivated.Body, &inactive) != nil || inactive.ID != resource.ID || inactive.Active == nil || *inactive.Active || string(deactivated.ETag) == resource.Meta.Version {
		t.Fatal("establish real inactive native resource without a source withdrawal", err)
	}
	// This is only the initial stale source discrepancy, matching existing
	// Reference/native membership fixtures; never seed an effect or outcome.
	if _, err = f.pool.Raw().Exec(ctx, `INSERT INTO organization.directory_membership_grants(tenant_id,organization_id,user_id,member_version,provider_id,connection_id,resource_id,version,active) VALUES($1,$2,$3,1,$4,$5,$6,1,true)`, string(otpTenant), string(source.config.Scope.OrganizationID), target, string(created.Connection.ProviderID), string(created.Connection.ConnectionID), resource.ID); err != nil {
		t.Fatal("establish the initial exact active managed contribution", err)
	}
	var originalOrganizationVersion, originalMembers int64
	if err = f.pool.Raw().QueryRow(ctx, `SELECT version,member_count FROM organization.organizations WHERE tenant_id=$1 AND organization_id=$2`, string(otpTenant), string(source.config.Scope.OrganizationID)).Scan(&originalOrganizationVersion, &originalMembers); err != nil {
		t.Fatal(err)
	}
	protected := func() string {
		t.Helper()
		var wire string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object('users',(SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id) FROM identity.users u WHERE tenant_id=$1),'projections',(SELECT jsonb_agg(to_jsonb(u) ORDER BY resource_id) FROM scim.users u WHERE tenant_id=$1),'other_members',(SELECT jsonb_agg(to_jsonb(m) ORDER BY user_id) FROM organization.memberships m WHERE tenant_id=$1 AND NOT(user_id=$2)))::text`, string(otpTenant), target).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		return wire
	}
	before := protected()
	proveReferenceManagedWithdrawalDocument(t, document, enabled)
	mode := "dry-run"
	if enabled {
		mode = "apply"
	}
	selector := map[string]any{"connectionID": created.Connection.ConnectionID, "expectedVersion": 1, "mode": mode, "limit": 1}
	request := marshal(selector)
	const key = "reference-native-withdrawal-original"
	first := call(route, "", key, request, true, http.StatusOK)
	var envelope map[string]json.RawMessage
	if json.Unmarshal(first, &envelope) != nil || len(envelope) != 1 || len(envelope["result"]) == 0 {
		t.Fatal("reconciliation returned another authority or credential instead of only its result")
	}
	var result struct {
		Result struct {
			TenantID             identity.TenantID              `json:"tenantID"`
			OrganizationID       string                         `json:"organizationID"`
			ProviderID           scim.ProviderID                `json:"providerID"`
			ConnectionID         scim.ConnectionID              `json:"connectionID"`
			Mode                 string                         `json:"mode"`
			Examined             uint32                         `json:"examined"`
			ConnectionVersion    uint64                         `json:"connectionVersion"`
			Counts               scim.ConnectionReconcileCounts `json:"counts"`
			NextCursor           string                         `json:"nextCursor"`
			ReconciliationCursor string                         `json:"reconciliationCursor"`
		} `json:"result"`
	}
	if json.Unmarshal(first, &result) != nil || result.Result.TenantID != otpTenant || result.Result.OrganizationID != string(source.config.Scope.OrganizationID) || result.Result.ProviderID != created.Connection.ProviderID || result.Result.ConnectionID != created.Connection.ConnectionID || result.Result.Mode != mode || result.Result.Examined != 1 || result.Result.ConnectionVersion != 1 || result.Result.Counts != (scim.ConnectionReconcileCounts{Remove: 1}) {
		t.Fatal("Reference did not return the exact one-source native reconciliation result")
	}
	if protected() != before {
		t.Fatal("reconciliation changed identity/projection bytes or another member's authority")
	}
	if !enabled {
		selector["mode"] = "apply"
		call(route, "", "reference-default-does-not-apply", marshal(selector), true, http.StatusBadRequest)
		var active bool
		var count int
		if err = f.pool.Raw().QueryRow(ctx, `SELECT g.active AND g.version=1 AND m.state='active' AND m.version=1 AND m.authorization_version=1 AND o.version=$7 AND o.member_count=$8,
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose IN ('identity.scim.connection-reconcile-apply','identity.scim.connection-reconcile.withdraw-membership'))
 FROM organization.directory_membership_grants g JOIN organization.memberships m ON m.tenant_id=g.tenant_id AND m.organization_id=g.organization_id AND m.user_id=g.user_id JOIN organization.organizations o ON o.tenant_id=m.tenant_id AND o.organization_id=m.organization_id
 WHERE g.tenant_id=$1 AND g.organization_id=$2 AND g.user_id=$3 AND g.provider_id=$4 AND g.connection_id=$5 AND g.resource_id=$6`, string(otpTenant), string(source.config.Scope.OrganizationID), target, string(created.Connection.ProviderID), string(created.Connection.ConnectionID), resource.ID, originalOrganizationVersion, originalMembers).Scan(&active, &count); err != nil || !active || count != 0 || protected() != before {
			t.Fatal("default DryRun selected membership Apply", err)
		}
		return
	}
	if result.Result.NextCursor != "" || result.Result.ReconciliationCursor != "" {
		t.Fatal("single-withdrawal Apply invented a continuation")
	}
	state := func() string {
		t.Helper()
		return referenceManagedWithdrawalCommittedState(t, ctx, f, human.user, identity.UserID(target), created.Connection, resource.ID, authority.PolicyNamespace, string(authority.SubjectID), originalOrganizationVersion, originalMembers)
	}
	committed := state()
	for range 2 {
		replay := call(route, "", key, request, true, http.StatusOK)
		if !bytes.Equal(replay, first) || state() != committed || protected() != before {
			t.Fatal("same HTTP key repeated withdrawal, changed native parent/child custody or refreshed authority")
		}
	}
}

func proveReferenceManagedWithdrawalDocument(t *testing.T, wire []byte, enabled bool) {
	t.Helper()
	var document struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
			RequestBody struct {
				Content map[string]struct {
					Schema struct {
						Properties map[string]json.RawMessage `json:"properties"`
					} `json:"schema"`
				} `json:"content"`
			} `json:"requestBody"`
		} `json:"paths"`
	}
	if json.Unmarshal(wire, &document) != nil {
		t.Fatal("decode actual Reference OpenAPI")
	}
	operation := document.Paths["/v1/scim/connection-reconcile"]["post"]
	if operation.OperationID != "identity.scim.connection-reconcile" {
		t.Fatal("Apply replaced the existing reconciliation route")
	}
	properties := operation.RequestBody.Content["application/json"].Schema.Properties
	var mode struct {
		Const string          `json:"const"`
		Enum  json.RawMessage `json:"enum"`
	}
	var limit struct {
		Maximum int `json:"maximum"`
	}
	if json.Unmarshal(properties["mode"], &mode) != nil || json.Unmarshal(properties["limit"], &limit) != nil {
		t.Fatal("missing actual reconciliation schema")
	}
	wantMode, wantLimit := "dry-run", 128
	if enabled {
		wantMode, wantLimit = "apply", 1
	}
	if mode.Const != wantMode || len(mode.Enum) != 0 || limit.Maximum != wantLimit {
		t.Fatal("Reference advertised another unselected reconciliation profile", mode.Const, limit.Maximum)
	}
}

func referenceManagedWithdrawalCommittedState(t *testing.T, ctx context.Context, f liveStores, actor, target identity.UserID, connection scimhttp.ManagedConnectionView, resource, namespace, subject string, originalVersion, originalMembers int64) string {
	t.Helper()
	var state, version, memberVersion, memberAuthority, grantVersion, authorityVersion string
	var active bool
	var organizationVersion, members int64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT m.state,m.version::text,m.authorization_version::text,g.active,g.version::text,a.version::text,o.version,o.member_count FROM organization.memberships m JOIN organization.directory_membership_grants g ON g.tenant_id=m.tenant_id AND g.organization_id=m.organization_id AND g.user_id=m.user_id AND g.member_version=1 AND g.provider_id=$4 AND g.connection_id=$5 AND g.resource_id=$6 JOIN organization.organizations o ON o.tenant_id=m.tenant_id AND o.organization_id=m.organization_id JOIN authorization_subject_authorities a ON a.tenant_id=m.tenant_id AND a.policy_namespace=$7 AND a.subject_id=$8 WHERE m.tenant_id=$1 AND m.organization_id=$2 AND m.user_id=$3`, string(otpTenant), string(connection.OrganizationID), string(target), string(connection.ProviderID), string(connection.ConnectionID), resource, namespace, subject).Scan(&state, &memberVersion, &memberAuthority, &active, &grantVersion, &authorityVersion, &organizationVersion, &members); err != nil || state != "removed" || memberVersion != "2" || memberAuthority != "2" || active || grantVersion != "2" || authorityVersion != "2" || organizationVersion != originalVersion+1 || members != originalMembers-1 {
		t.Fatal("HTTPS Apply did not retire only its last exact source once", err)
	}
	var parent, child, audits, effects, events, correlated int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.scim.connection-reconcile-apply' AND state='committed'),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.scim.connection-reconcile.withdraw-membership' AND state='committed'),
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.purpose IN ('identity.scim.connection-reconcile-apply','identity.scim.connection-reconcile.withdraw-membership')),
 (SELECT count(*) FROM organization.command_effects WHERE tenant_id=$1 AND organization_id=$2 AND user_id=$3 AND actor_id=$4 AND operation='identity.scim.connection-reconcile.withdraw-membership' AND before_version=1 AND after_version=2),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN identity.commands c USING(command_id) WHERE c.tenant_id=$1 AND c.purpose IN ('identity.scim.connection-reconcile-apply','identity.scim.connection-reconcile.withdraw-membership')),
 (SELECT count(*) FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id JOIN identity.commands c ON c.command_id=b.command_id JOIN identity.commands p ON r.correlation_id=translate(rtrim(encode(p.command_id,'base64'),'='),'+/','-_') AND p.tenant_id=c.tenant_id WHERE c.tenant_id=$1 AND c.purpose='identity.scim.connection-reconcile.withdraw-membership' AND p.purpose='identity.scim.connection-reconcile-apply' AND r.actor_id=$4 AND r.subject_id=$5),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY purpose,command_id)::text FROM identity.commands c WHERE tenant_id=$1 AND purpose IN ('identity.scim.connection-reconcile-apply','identity.scim.connection-reconcile.withdraw-membership'))`, string(otpTenant), string(connection.OrganizationID), string(target), string(actor), resource).Scan(&parent, &child, &audits, &effects, &events, &correlated, &version); err != nil || parent != 1 || child != 1 || audits != 2 || effects != 1 || events != 0 || correlated != 1 {
		t.Fatal("HTTPS Apply lost exact original human parent/child/audit/effect custody or emitted projection lifecycle", err)
	}
	return version
}
