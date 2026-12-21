//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestReferencePostgresSCIMConnectionService(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, scimManagedRead: true,
		scimManagedCreate: true, scimManagedUsersCreate: true, scimManagedUsersList: true, scimManagedUsersGet: true,
		scimManagedConnectionReconcile: true, scimConnectionService: true,
		scimManagedMappingUpdate: true, scimManagedRotation: true, scimManagedTokenRevoke: true, scimManagedConnectionDelete: true,
	})
}

type referenceConnectionServicePolicy struct {
	base *referenceManagedReadPolicy
	deny atomic.Bool
}

func (p *referenceConnectionServicePolicy) Decide(ctx context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if ctx.Err() != nil || d.Validate() != nil {
		return authorization.Decision{}, authorization.ErrDecisionUnavailable
	}
	if p.deny.Load() {
		return authorization.Decision{Outcome: authorization.Deny, Revision: d.PolicyRevision}, nil
	}
	switch d.Request.Action {
	case "org:scim-credentials", "org:scim-reconcile",
		"identity.scim.connection-update", "identity.scim.connection-update.recover",
		"identity.scim.connection-rotate", "identity.scim.connection-rotate.recover",
		"identity.scim.connection-token-revoke", "identity.scim.connection-token-revoke.recover",
		"identity.scim.connection-delete", "identity.scim.connection-delete.recover",
		"identity.scim.connection-reconcile", "identity.scim.connection-reconcile.recover":
		p.base.mu.RLock()
		actor := p.base.actor
		p.base.mu.RUnlock()
		allowed := d.PolicyRevision == 9 && d.Request.Tenant == otpTenant && d.Request.Subject.Kind == authorization.SubjectUser && d.Request.Subject.ID == authorization.SubjectID(actor)
		if strings.HasPrefix(string(d.Request.Action), "org:") {
			allowed = allowed && d.Request.Resource.Type == "organization" && d.Request.Resource.ID == authorization.ResourceID(p.base.organization)
		} else {
			route := strings.TrimSuffix(string(d.Request.Action), ".recover")
			allowed = allowed && (d.Request.Resource.Type == "identity.user" && d.Request.Resource.ID == authorization.ResourceID(actor) ||
				d.Request.Resource.Type == "identity.request-admission" && d.Request.Resource.ID == authorization.ResourceID(route))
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

func configureReferenceSCIMConnectionService(t *testing.T, c *reference.StoreConfiguration, source referenceDirectorySCIMSource) {
	t.Helper()
	if c.HTTPManagedSCIMCreate == nil || c.HTTPManagedSCIMRead == nil || c.HTTPManagedSCIMConnectionReconcile == nil {
		t.Fatal("typed connection journey requires the original selected HTTP/native graph")
	}
	policy := &referenceConnectionServicePolicy{base: &referenceManagedReadPolicy{organization: source.config.Scope.OrganizationID}}
	c.HTTPManagedSCIMCreate.Authorization = policy
	c.HTTPManagedSCIMRead.Authorization = policy
	c.HTTPManagedSCIMConnectionReconcile.Native.Authorization = policy
}

func proveReferenceSCIMConnectionService(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base string, cookies []*http.Cookie, csrf string, source referenceDirectorySCIMSource) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	human := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	policy := c.HTTPManagedSCIMCreate.Authorization.(*referenceConnectionServicePolicy)
	policy.base.mu.Lock()
	policy.base.actor = human.user
	policy.base.mu.Unlock()
	profile := referenceManagedSCIMNativeConfiguration(c.HTTPManagedSCIMCreate)
	if _, err := authoritypg.InitializeAuthority(ctx, f.pool.Raw(), authoritypg.AuthorityScope{TenantID: otpTenant,
		PolicyNamespace: profile.Provisioning.AuthorityNamespace, SubjectID: authorization.SubjectID(profile.Provisioning.ActorID)}, time.Second); err != nil {
		t.Fatal("initialize original provisioning principal", err)
	}
	service, err := features.ManagedSCIMConnectionService(human.auth)
	if err != nil {
		t.Fatal("select original Reference connection owner", err)
	}
	path, err := scim.ParseMappingPath("userName", nil, profile.Provisioning.Limits)
	if err != nil {
		t.Fatal(err)
	}
	mappings, err := scim.NewMappingSet([]scim.Mapping{{Source: path, Target: profile.Provisioning.UserNameField, Writable: true}})
	if err != nil {
		t.Fatal(err)
	}
	key := func(raw string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	create := scim.ConnectionCreateRequest{OrganizationID: source.config.Scope.OrganizationID, ProviderID: "reference-closed-service", Mappings: mappings, IdempotencyKey: key("reference-closed-create")}
	created, err := service.ConnectionCreate(ctx, create)
	if err != nil || created.Bearer.Token() == "" || created.TokenID == "" || created.Connection.Version() != 1 {
		t.Fatal("typed Reference Create did not retain actual native issuance", err)
	}
	id := created.Connection.Scope().ProviderConnectionID
	if got, err := service.ConnectionCreate(ctx, create); err != nil || got.Connection.Scope() != created.Connection.Scope() || got.Bearer.Token() != "" || got.TokenID != "" {
		t.Fatal("typed Reference Create replay reissued or changed original", err)
	}
	if got, err := service.ConnectionGet(ctx, scim.ConnectionGetRequest{ConnectionID: id}); err != nil || got.Connection.Version() != 1 {
		t.Fatal("typed Reference Get lost native projection", err)
	}
	if got, err := service.ConnectionList(ctx, scim.ConnectionListRequest{OrganizationID: create.OrganizationID, Limit: 1}); err != nil || len(got.Connections) != 1 || got.Connections[0].Scope().ProviderConnectionID != id {
		t.Fatal("typed Reference List lost exact organization scope", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/scim/connection-get?connectionID="+string(id), nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+human.auth.Bearer.Token())
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	wire, readErr := io.ReadAll(io.LimitReader(response.Body, 8193))
	closeErr := response.Body.Close()
	var observed scimhttp.ManagedConnectionView
	if readErr != nil || closeErr != nil || len(wire) > 8192 || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || json.Unmarshal(wire, &observed) != nil || observed.ConnectionID != id || observed.Version != 1 {
		t.Fatal("existing HTTPS transport could not observe typed Reference creation")
	}
	clear(wire)
	token, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal(err)
	}
	binding := reference.ManagedSCIMConnectionCookieBinding{Authentication: human.auth, CSRFToken: token, IdempotencyKey: key("reference-closed-reconcile")}
	cookie, err := features.ManagedSCIMConnectionServiceWithCookieReconciliation(human.auth, binding)
	if err != nil {
		t.Fatal(err)
	}
	selector := scim.ConnectionReconcileRequest{ConnectionID: id, ExpectedVersion: 1, Mode: scim.ConnectionReconcileDryRun, Limit: 1}
	if _, err := service.ConnectionReconcile(ctx, selector); err == nil {
		t.Fatal("bearer binding substituted cookie reconciliation")
	}
	inspection, err := cookie.ConnectionReconcile(ctx, selector)
	if err != nil || inspection.Validate(selector, profile.Provisioning.Limits) != nil || inspection.Scope != created.Connection.Scope() {
		t.Fatal("separately bound typed reconciliation lost actual original", err)
	}
	if got, err := cookie.ConnectionReconcile(ctx, selector); err != nil || got != inspection {
		t.Fatal("typed cookie retry changed original", err)
	}
	foreign := binding
	foreign.Authentication.TenantID = "AAAAAAAAAAAAAAAAAAAAAg"
	if got, err := features.ManagedSCIMConnectionServiceWithCookieReconciliation(human.auth, foreign); err == nil || got != nil {
		t.Fatal("foreign cookie tenant acquired selected owner")
	}
	missing := binding
	missing.CSRFToken = session.CSRFToken{}
	denied, err := features.ManagedSCIMConnectionServiceWithCookieReconciliation(human.auth, missing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := denied.ConnectionReconcile(ctx, selector); err == nil {
		t.Fatal("typed retry bypassed stored cookie synchronizer")
	}
	displayName, err := scim.ParseMappingPath("displayName", nil, profile.Provisioning.Limits)
	if err != nil {
		t.Fatal(err)
	}
	mappings, err = scim.NewMappingSet(append(mappings.Entries(), scim.Mapping{Source: displayName, Target: profile.Provisioning.DisplayNameField, Writable: true}))
	if err != nil {
		t.Fatal(err)
	}
	update := scim.ConnectionUpdateRequest{OrganizationID: create.OrganizationID, ProviderID: create.ProviderID, ConnectionID: id, ExpectedVersion: 1, Mappings: mappings, DeprovisionPolicy: scim.RemoveMembership, IdempotencyKey: key("reference-closed-update")}
	if got, err := service.ConnectionUpdate(ctx, update); err != nil || got.Connection.Version() != 2 {
		t.Fatal("typed update lost native successor", err)
	}
	native := referenceManagedUsersNative(t, c, source, profile)
	command, err := native.PrepareConnectionRotate(ctx, scimpg.ConnectionRotatePreparationRequest{Authentication: human.auth, ConnectionID: id, ExpectedVersion: 2})
	if err != nil {
		t.Fatal(err)
	}
	rotate := scim.ConnectionRotateRequest{ConnectionID: id, ExpectedVersion: 2, Command: command}
	rotated, err := service.ConnectionRotate(ctx, rotate)
	if err != nil || rotated.Connection.Version() != 3 || rotated.Bearer.Token() == "" || rotated.TokenID == "" || rotated.PreviousCredentialID != identity.SubjectID(created.TokenID) {
		t.Fatal("typed rotation lost exact native prepared command", err)
	}
	if got, err := service.ConnectionRotate(ctx, rotate); err != nil || got.Bearer.Token() != "" || got.TokenID != "" || got.Connection.Version() != 3 {
		t.Fatal("typed rotation replay reissued successor", err)
	}
	for _, test := range []struct {
		request scim.Request
		allowed bool
	}{
		{scim.Request{Operation: scim.UserList, Credential: created.Bearer}, false},
		{scim.Request{Operation: scim.UserList, Credential: rotated.Bearer}, true},
	} {
		got, err := native.ExecuteManagedProvisioning(ctx, otpTenant, test.request)
		if test.allowed && (err != nil || got.Status != 200) || !test.allowed && (err == nil || got.Status != 0) {
			t.Fatal("typed rotation broke actual provisioning custody", err)
		}
	}
	command, err = native.PrepareConnectionTokenRevoke(ctx, scimpg.ConnectionTokenRevokePreparationRequest{Authentication: human.auth, ConnectionID: id, ExpectedVersion: 3, TokenID: rotated.TokenID})
	if err != nil {
		t.Fatal(err)
	}
	revoke := scim.ConnectionTokenRevokeRequest{ConnectionID: id, ExpectedVersion: 3, TokenID: rotated.TokenID, Command: command}
	for range 2 {
		if got, err := service.ConnectionTokenRevoke(ctx, revoke); err != nil || got.Propagation != scim.Revoked {
			t.Fatal("typed revoke lost exact original propagation", err)
		}
	}
	if got, err := native.ExecuteManagedProvisioning(ctx, otpTenant, scim.Request{Operation: scim.UserList, Credential: rotated.Bearer}); err == nil || got.Status != 0 {
		t.Fatal("typed revoke left successor usable")
	}
	deleted, err := service.ConnectionDelete(ctx, scim.ConnectionDeleteRequest{ConnectionID: id, ExpectedVersion: 4})
	if err != nil || deleted.Validate() != nil || !deleted.Deletion.LocalAuthorityDenied {
		t.Fatal("typed delete lost disable-first native cascade", err)
	}
	policy.deny.Store(true)
	if _, err := service.ConnectionGet(ctx, scim.ConnectionGetRequest{ConnectionID: id}); err == nil {
		t.Fatal("typed handle cached former authority")
	}
	if got, err := service.ConnectionCreate(ctx, create); err == nil || got.Bearer.Token() != "" || got.Connection.Version() != 0 {
		t.Fatal("typed handle disclosed original after authority denial")
	}
}
