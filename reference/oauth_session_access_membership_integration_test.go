//go:build integration

package reference_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	organization "github.com/faustbrian/go-organization"
	"golang.org/x/oauth2"
)

func TestReferencePostgresOAuthMembershipSessionAccess(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, oauthMembershipSessionAccess: true, postgresBaseline: true})
}

type referenceMembershipSessionAccessPolicy struct{}

func (referenceMembershipSessionAccessPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if strings.HasPrefix(string(c.Request.Action), "identity.oauth-server.") {
		return (referenceSessionAccessPolicy{}).Decide(ctx, c)
	}
	return (referenceOrganizationPolicy{}).Decide(ctx, c)
}

func proveReferenceOAuthMembershipSessionAccess(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, origin string, user, secondUser identity.UserID, cookies []*http.Cookie, wireCSRF string, warm *referenceOAuthMemberSessionWarmWitness) {
	t.Helper()
	if len(cookies) != 1 || cookies[0] == nil {
		t.Fatal("original browser required for native explicit consent")
	}
	browser := auth.NewBearerCredential(cookies[0].Value)
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal(err)
	}
	signin, org := *c.PasswordSignin, *c.Organization
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	c.PasswordSignin, c.HTTPPasswordSignin = &signin, nil
	org.ActiveSelection = true
	c.Organization, c.HTTPOrganization = &org, nil
	if c.HTTPSession != nil {
		httpSession := *c.HTTPSession
		httpSession.Transport, httpSession.TrustedOrigins = session.CredentialBearer, nil
		c.HTTPSession = &httpSession
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	selected := organization.ID(id)
	org.SelectOrganizationID = func(ctx context.Context) (organization.ID, error) { return selected, ctx.Err() }
	profile := configureReferenceOAuthSessionAccess(t, c, origin)
	profile.EnableHTTP = false
	profile.ResourceCache = oauth.ResourceCachePolicy{Capacity: 2, ClockUncertainty: time.Millisecond, DecisionRaceBudget: time.Millisecond}
	selection := reference.OAuthMembershipSessionAccessConfiguration{SessionAccess: profile, OrganizationID: selected}
	compose := func(selection reference.OAuthMembershipSessionAccessConfiguration) (reference.StoreSet, reference.FeatureSet) {
		t.Helper()
		stores, err := reference.ComposeStoresWithOAuthMembershipSessionAccess(c, deps, selection)
		if err != nil {
			t.Fatal("compose explicitly selected native member graph", err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := stores.Close(cleanup); err != nil {
				t.Error(err)
			}
		})
		providers, err := reference.ComposeProviders(stores)
		if err != nil {
			t.Fatal(err)
		}
		queue, err := reference.ComposeWorkers(stores, providers, workers...)
		if err != nil {
			t.Fatal(err)
		}
		features, err := reference.ComposeFeatures(stores, providers, queue)
		if err != nil {
			t.Fatal(err)
		}
		return stores, features
	}
	stores, features := compose(selection)
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"oauth-server/postgres", "capability/postgres/identity", "organization/postgres", "identity/session/postgres"})
	apply.CommandID = "migration_member_session_access_0001"
	apply.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("apply-member-session-access"))
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("install native member history after organization/session owners", err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize native member graph", err)
	}
	common, err := features.OAuthSessionAccess()
	if err != nil {
		t.Fatal(err)
	}
	member, err := features.OAuthMembershipSessionAccess()
	if err != nil {
		t.Fatal(err)
	}
	first := referenceAPIKeyBearer(t, ctx, features, c, origin, user)
	second := referenceAPIKeyBearer(t, ctx, features, c, origin, secondUser, "organization-recipient@example.invalid")
	orgs, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	firstAuth := organization.Authentication{TenantID: otpTenant, Bearer: first.Bearer}
	secondAuth := organization.Authentication{TenantID: otpTenant, Bearer: second.Bearer}
	key := func(label string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(label))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	created, err := orgs.Create(ctx, organization.CreateOperationRequest{Authentication: firstAuth, IdempotencyKey: key("member-access-create"), Name: "Member access", Slug: "member-access", CorrelationID: "member-access-create"}, "127.0.0.1")
	if err != nil || created.OrganizationID != selected || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create actual configured organization", err)
	}
	added, err := orgs.AddMember(ctx, organization.AddMemberOperationRequest{Authentication: firstAuth, IdempotencyKey: key("member-access-second-owner"), OrganizationID: selected, UserID: secondUser, Role: organization.RoleOwner, OrganizationVersion: 1, CorrelationID: "member-access-second-owner"}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("add actual independently registered second owner", err)
	}
	// Consent remains the same native browser interaction. The genuine bearer
	// belongs to that same human but cannot stand in for browser CSRF custody.
	verifier := oauth2.GenerateVerifier()
	begin, err := common.Authorize(ctx, oauth.AuthorizeRequest{TenantID: otpTenant, Session: browser, Network: "127.0.0.1", Request: oauth.AuthorizationRequest{
		ClientID: profile.Protocol.Clients[0].ID, RedirectURI: referenceOIDCRedirect, Resource: profile.Protocol.Resource, Scopes: []string{"identity:read"}, CodeChallenge: oauth2.S256ChallengeFromVerifier(verifier)}})
	if err != nil || begin.Outcome != oauth.ConsentRequired {
		t.Fatal("original browser did not enter native consent", err)
	}
	continuation, err := begin.Continuation.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	approved, err := common.Continue(ctx, oauth.ContinueRequest{TenantID: otpTenant, Session: browser, CSRF: csrf, ClientID: profile.Protocol.Clients[0].ID, Continuation: continuation, Origin: origin, Network: "127.0.0.1", Approve: true, Scopes: []string{"identity:read"}})
	if err != nil || approved.Outcome != oauth.AuthorizationRedirect {
		t.Fatal("original browser did not commit explicit native consent", err)
	}
	request := oauthpg.SessionAccessProofRequest{TenantID: otpTenant, Session: first.Bearer, Origin: origin, Network: "127.0.0.1", RequestKey: key("member-proof-unselected")}
	if out, err := member.Prepare(ctx, request); err == nil || out.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("unselected bearer acquired member proof", err)
	}
	original, err := orgs.GetActiveOrganization(ctx, organization.ActiveOrganizationReadRequest{Authentication: firstAuth, CorrelationID: "member-access-current"})
	if err != nil || original.SessionID == "" || original.Selected {
		t.Fatal("read the real original unselected bearer", err)
	}
	chosen, err := orgs.SetActiveOrganization(ctx, organization.ActiveOrganizationOperationRequest{Authentication: firstAuth, IdempotencyKey: key("member-access-select"), SessionID: original.SessionID, OrganizationID: selected, CorrelationID: "member-access-select"}, "127.0.0.1")
	if err != nil || chosen.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("select actual member's original bearer", err)
	}
	foreign := selection
	foreign.OrganizationID = "foreign-organization"
	_, foreignFeatures := compose(foreign)
	if err := foreignFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	foreignMember, err := foreignFeatures.OAuthMembershipSessionAccess()
	if err != nil {
		t.Fatal(err)
	}
	request.RequestKey = key("member-proof-foreign")
	if out, err := foreignMember.Prepare(ctx, request); err == nil || out.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("foreign configured organization acquired member proof", err)
	}
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := common.InstallSigningKey(ctx, "member-access-key", signingKey); err != nil {
		t.Fatal(err)
	}
	if _, err := common.PublishSigningKeys(ctx); err != nil {
		t.Fatal(err)
	}
	if err := common.ActivateSigningKey(ctx, "member-access-key"); err != nil {
		t.Fatal(err)
	}
	request.RequestKey = key("member-proof-original")
	proof, err := member.Prepare(ctx, request)
	if err != nil || proof.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual selected member did not receive native one-use proof", err)
	}
	tokenRequest := oauthpg.SessionTokenRequest{SessionAccessProofRequest: request, Proof: proof.Proof, ProofCommandID: proof.Completion.CommandID, GrantID: proof.GrantID}
	tokenRequest.RequestKey = key("member-token-original")
	issued, err := member.SessionToken(ctx, tokenRequest)
	if err != nil || issued.Completion.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual member did not receive original native JWT", err)
	}
	wire, err := issued.AccessToken.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	verify := oauth.ResourceVerifyRequest{AccessToken: wire, Scope: "identity:read"}
	principal, err := member.Verify(ctx, verify)
	if err != nil || principal.Subject() != user || string(principal.OrganizationID()) != string(selected) || principal.RequireScope("identity:read") != nil {
		t.Fatal("typed member principal changed actual human or organization", err)
	}
	evidence := principal.MembershipEvidence()
	if evidence.ValidUntil.After(evidence.ReadStartedAt.Add(20*time.Second)) || !principal.ValidUntil().Before(issued.ExpiresAt) {
		t.Fatal("member principal exceeded its original authority window")
	}
	strict := selection
	strict.SessionAccess.ResourceCache = oauth.ResourceCachePolicy{}
	_, strictFeatures := compose(strict)
	if err := strictFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	strictMember, err := strictFeatures.OAuthMembershipSessionAccess()
	if err != nil {
		t.Fatal(err)
	}
	if warm != nil {
		warm.prime(t, ctx, compose, selection, verify, member, principal, issued.ExpiresAt)
	}
	removed, err := orgs.RemoveMember(ctx, organization.RemoveMemberOperationRequest{Authentication: secondAuth, OrganizationID: selected, UserID: user, OrganizationVersion: 2, MemberVersion: 1, CorrelationID: "member-access-remove"}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("remove the exact original native member", err)
	}
	if out, err := strictMember.Verify(ctx, verify); err == nil || out.RequireScope("identity:read") == nil {
		t.Fatal("strict verification accepted removed member", err)
	}
	request.RequestKey = key("removed-member-proof")
	if out, err := member.Prepare(ctx, request); err == nil || out.Proof.ValidateBounds(1, 16<<10) == nil {
		t.Fatal("removed member obtained a fresh proof", err)
	}
	for range 3 {
		current, err := member.Verify(ctx, verify)
		if err != nil || current.MembershipEvidence() != evidence || current.ValidUntil() != principal.ValidUntil() {
			t.Fatal("warm verification renewed original member evidence", err)
		}
	}
	if warm != nil {
		warm.afterRemoval(t, ctx)
	}
	if wait := time.Until(principal.ValidUntil()); wait <= 0 || wait > 20*time.Second {
		t.Fatal("original warm deadline is not a bounded future instant")
	} else {
		timer := time.NewTimer(wait + time.Millisecond)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if principal.RequireScope("identity:read") == nil {
		t.Fatal("copied principal survived original member cutoff")
	}
	if out, err := member.Verify(ctx, verify); err == nil || out.RequireScope("identity:read") == nil {
		t.Fatal("warm cache renewed removed member after original cutoff", err)
	}
	if warm != nil {
		warm.afterOriginalCutoff(t, ctx)
	}
	var unavailable identity.UnavailableError
	if _, err := common.Verify(ctx, verify); !errors.As(err, &unavailable) {
		t.Fatal("membership owner entered ordinary resource profile", err)
	}
}
