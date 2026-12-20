//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionvalkey "github.com/faustbrian/go-identity/session/valkey"
	organization "github.com/faustbrian/go-organization"
)

func TestReferenceSessionCacheIndependentGraphsMembershipRemoval(t *testing.T) {
	if os.Getenv("IDENTITY_REFERENCE_SESSION_CACHE_FIXTURE") == "" && os.Getenv("VALKEY_TLS_ENDPOINT") == "" {
		t.Skip("requires an explicit owned local TLS Valkey fixture")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		organization: true, sessionCacheMembership: true, postgresBaseline: true,
	})
}

func newReferenceSessionMembershipCacheProof(t *testing.T) *referenceSessionCacheProof {
	t.Helper()
	if os.Getenv("IDENTITY_REFERENCE_SESSION_CACHE_FIXTURE") != "" {
		return newReferenceSessionCacheProof(t)
	}
	trust, err := os.ReadFile(os.Getenv("VALKEY_TLS_CA_FILE"))
	if err != nil {
		t.Fatal("owned TLS Valkey trust bundle unavailable")
	}
	password, err := os.ReadFile(os.Getenv("VALKEY_TLS_PASSWORD_FILE"))
	if err != nil {
		t.Fatal("owned TLS Valkey credential unavailable")
	}
	defer clear(password)
	secret, err := sessionvalkey.NewSecret(password)
	if err != nil {
		t.Fatal("owned TLS Valkey credential invalid")
	}
	namespace, err := sessionvalkey.NewSecret(bytes.Repeat([]byte{193}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &referenceSessionCacheProof{configuration: reference.SessionCacheConfiguration{
		Codec: session.EncryptedCacheConfig{Issuer: "deployment", Environment: "reference-test", DeploymentEpoch: 1,
			KeyReference: "issue-envelope", MaximumAge: 20 * time.Second, MaximumBytes: 32768},
		Valkey: sessionvalkey.Config{Profile: "positive-cache", Topology: "standalone", Endpoint: os.Getenv("VALKEY_TLS_ENDPOINT"),
			Username: "default", Password: secret, NamespaceKey: namespace, Namespace: "reference-session-membership",
			TrustPEM: trust, DeploymentEpoch: 1, MaximumDuration: 3 * time.Second, CacheTimeout: 100 * time.Millisecond,
			MaximumConcurrent: 4, MaximumScopes: 128, MaximumPayloadBytes: 32768},
	}}
}

// Registration and selection use their existing native owners. Each reader
// below has its own graph, SessionService, codec and transport; only the trusted
// PostgreSQL state, envelope keys and configured Valkey namespace are shared.
func proveReferenceSessionCacheMembership(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	workerConfigs []deliverypg.WorkerConfig, serverConfig reference.ReferenceConfig, original reference.FeatureSet, workers reference.WorkerSet,
	client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string,
) {
	t.Helper()
	member := registerReferenceOrganizationHuman(t, ctx, client, base, origin, original, workers, messages, "session-cache-member")
	originalSessions, err := original.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	administrator := organizationHumanFromSession(t, ctx, originalSessions, cookies, csrf)

	signin, selectedOrganization, selectedSession, httpSession := *c.PasswordSignin, *c.Organization, *c.Session, *c.HTTPSession
	signin.Native.Transport, signin.Native.CSRFKey, signin.Native.Issuance.Cookie = password.BearerSignin, session.CSRFKey{}, session.CookiePolicy{}
	selectedOrganization.ActiveSelection = true
	httpSession.Transport, httpSession.TrustedOrigins = session.CredentialBearer, nil
	c.PasswordSignin, c.Organization, c.Session, c.HTTPSession = &signin, &selectedOrganization, &selectedSession, &httpSession
	c.HTTPPasswordSignin, c.HTTPOrganization = nil, nil

	controlStores, control := composeReferenceAPIKeyGraph(t, c, deps, workerConfigs)
	apply := applyRequest(t, ctx, controlStores, []reference.ModuleID{"identity/session/postgres"})
	apply.CommandID = "migration_session_cache_membership_0001"
	apply.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("session-cache-membership-history"))
	if result, err := controlStores.ReferenceMigrationApply(ctx, apply); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("install native organization selection history", err)
	}
	if err := control.Initialize(ctx); err != nil {
		t.Fatal("initialize native organization selection", err)
	}
	organizations, err := control.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	key := func(value string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	created, err := organizations.Create(ctx, organization.CreateOperationRequest{
		Authentication: administrator.auth, IdempotencyKey: key("session-cache-organization"),
		Name: "Session cache membership", Slug: "session-cache-membership", CorrelationID: "session-cache-create",
	}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("create native organization", err)
	}
	organizationID := created.OrganizationID
	added, err := organizations.AddMember(ctx, organization.AddMemberOperationRequest{
		Authentication: administrator.auth, IdempotencyKey: key("session-cache-add-member"), OrganizationID: organizationID,
		OrganizationVersion: 1, UserID: member.user, Role: organization.RoleMember, CorrelationID: "session-cache-add",
	}, "127.0.0.1")
	if err != nil || added.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("admit genuine registered organization member", err)
	}
	authentication := referenceAPIKeyBearer(t, ctx, control, c, origin, member.user, "session-cache-member@example.invalid")
	token, err := session.ParseToken(authentication.Bearer.Token())
	if err != nil {
		t.Fatal("genuine native bearer custody unavailable")
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	request := session.GetRequest{TenantID: otpTenant, Credential: credential}
	native, err := control.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	beforeSelection, err := native.Get(ctx, request)
	memberSession, bindingErr := beforeSelection.Session.Bindings()
	if err != nil || bindingErr != nil || !beforeSelection.Authenticated || memberSession.UserID != member.user {
		t.Fatal("genuine original member bearer not admitted", err)
	}
	selected, err := organizations.SetActiveOrganization(ctx, organization.ActiveOrganizationOperationRequest{
		Authentication: organization.Authentication{TenantID: otpTenant, Bearer: authentication.Bearer},
		IdempotencyKey: key("session-cache-select"), SessionID: memberSession.SessionID,
		OrganizationID: organizationID, CorrelationID: "session-cache-selection",
	}, "127.0.0.1")
	if err != nil || selected.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("select the original member session's organization", err)
	}
	proofs := []*referenceSessionCacheProof{newReferenceSessionMembershipCacheProof(t), newReferenceSessionMembershipCacheProof(t)}
	owners := make([]reference.SessionService, 2)
	readHTTP := make([]func() bool, 2)
	for i, proof := range proofs {
		selection, sessionConfig := c, *c.Session
		selection.Session = &sessionConfig
		proof.configure(t, &selection)
		dependencies := deps
		dependencies.PostgreSQL = proof.tracePrimary(t, ctx, deps.PostgreSQL)
		_, features := composeReferenceAPIKeyGraph(t, selection, dependencies, workerConfigs)
		if err := features.Initialize(ctx); err != nil {
			t.Fatal("initialize an independent selected cache graph", err)
		}
		owners[i], err = features.Sessions()
		if err != nil {
			t.Fatal(err)
		}
		server, err := reference.NewServer(serverConfig, dependencies, features)
		if err != nil {
			t.Fatal("compose independent selected cache HTTPS", err)
		}
		network := httptest.NewTLSServer(server.Handler())
		t.Cleanup(network.Close)
		httpClient := network.Client()
		httpClient.Timeout = 5 * time.Second
		readHTTP[i] = func() bool {
			t.Helper()
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, network.URL+"/v1/session/get", nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer "+authentication.Bearer.Token())
			response, err := httpClient.Do(r)
			if err != nil {
				t.Fatal("independent cache-selected HTTPS read", err)
			}
			body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
			closeErr := response.Body.Close()
			var result sessionhttp.GetResponse
			if readErr != nil || closeErr != nil || len(body) > 16384 || response.StatusCode != http.StatusOK ||
				response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 0 ||
				strings.Contains(string(body), authentication.Bearer.Token()) || json.Unmarshal(body, &result) != nil {
				t.Fatal("independent cache-selected HTTPS response lost shape, bounds or credential protection")
			}
			if result.Authenticated && (result.Principal == nil || result.Principal.UserID != member.user || string(result.Principal.TenantID) != otpTenant) ||
				!result.Authenticated && (result.Principal != nil || result.Session != nil || response.Header.Get("X-Session-Version") != "") {
				t.Fatal("independent cache-selected HTTPS response changed identity or disclosed denied metadata")
			}
			return result.Authenticated
		}
	}

	originalAdmission, err := owners[0].Get(ctx, request)
	readStarted := time.Unix(0, proofs[0].readStarted.Load())
	if err != nil || !originalAdmission.Authenticated || originalAdmission.ValidateAt(time.Now()) != nil || proofs[0].reads.Load() == 0 ||
		originalAdmission.ValidUntil().After(readStarted.Add(20*time.Second)) {
		t.Fatal("first graph did not acquire bounded primary admission", err)
	}
	originalSession, err := originalAdmission.Session.Bindings()
	if err != nil || originalSession.UserID != member.user {
		t.Fatal("primary admission changed the original member")
	}
	authority, err := originalSession.Authority.Bindings()
	if err != nil || !authority.Organization.Present || authority.ActiveOrganizationID != string(organizationID) {
		t.Fatal("primary admission lost the native organization selection")
	}
	assertWarm := func() {
		t.Helper()
		for i, owner := range owners {
			before := proofs[i].reads.Load()
			current, err := owner.Get(ctx, request)
			bindings, bindingErr := current.Session.Bindings()
			if err != nil || bindingErr != nil || !current.Authenticated || current.ValidateAt(time.Now()) != nil ||
				!current.ValidUntil().Equal(originalAdmission.ValidUntil()) || !reflect.DeepEqual(bindings, originalSession) ||
				proofs[i].reads.Load() != before || !readHTTP[i]() || proofs[i].reads.Load() != before {
				t.Fatal("an independent graph renewed or changed the original shared Valkey projection", err)
			}
		}
	}
	assertWarm()
	if proofs[1].reads.Load() != 0 {
		t.Fatal("second graph read primary instead of restoring the first graph's encrypted admission")
	}
	removedAt := time.Now()
	removed, err := organizations.RemoveMember(ctx, organization.RemoveMemberOperationRequest{
		Authentication: administrator.auth, OrganizationID: organizationID, OrganizationVersion: 2,
		UserID: member.user, MemberVersion: 1, CorrelationID: "session-cache-remove",
	}, "127.0.0.1")
	if err != nil || removed.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native member removal did not commit", err)
	}
	// Neither graph receives invalidation. Reuse and resealing must retain the
	// first authoritative admission deadline, including in the second graph.
	assertWarm()
	if denied, err := native.Get(ctx, request); err != nil || !reflect.DeepEqual(denied, session.GetResult{}) {
		t.Fatal("native authority still admitted the removed member", err)
	}
	timer := time.NewTimer(time.Until(originalAdmission.ValidUntil()) + 20*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("original source deadline exceeded the witness budget")
	}
	if originalAdmission.ValidateAt(time.Now()) == nil {
		t.Fatal("a copied admission survived its original exclusive deadline")
	}
	for range 2 {
		for i, owner := range owners {
			before := proofs[i].reads.Load()
			denied, err := owner.Get(ctx, request)
			if err != nil || !reflect.DeepEqual(denied, session.GetResult{}) || proofs[i].reads.Load() <= before || readHTTP[i]() || time.Since(removedAt) > 30*time.Second {
				t.Fatal("an independently warm graph admitted removed membership after the original cutoff", err)
			}
		}
	}
	readmitted, err := organizations.AddMember(ctx, organization.AddMemberOperationRequest{
		Authentication: administrator.auth, IdempotencyKey: key("session-cache-readmit-member"), OrganizationID: organizationID,
		OrganizationVersion: 3, MemberVersion: 2, UserID: member.user, Role: organization.RoleMember, CorrelationID: "session-cache-readmit",
	}, "127.0.0.1")
	if err != nil || readmitted.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native membership readmission did not commit", err)
	}
	for i, owner := range owners {
		before := proofs[i].reads.Load()
		denied, err := owner.Get(ctx, request)
		if err != nil || !reflect.DeepEqual(denied, session.GetResult{}) || proofs[i].reads.Load() <= before || readHTTP[i]() {
			t.Fatal("membership readmission resurrected the stale original session selection", err)
		}
	}
}
