//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

func TestReferencePostgresNativeAccountSet(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionAccountSets: true})
}

type referenceAccountSetPolicy struct{ referenceRegistrationPolicy }

func (p referenceAccountSetPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID != "" {
		switch r.Action {
		case "identity.session.container-enroll", "identity.session.select-active", "identity.session.container-enroll.recover", "identity.session.select-active.recover":
			if r.Resource.Type == "identity.user" && r.Resource.ID != "" || r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action) {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
	}
	return p.referenceRegistrationPolicy.Decide(ctx, c)
}

func configureReferenceAccountSets(t *testing.T, c *reference.StoreConfiguration, origin string) {
	t.Helper()
	maximum, err := session.NewMaximumSessionsPolicy(2)
	if err != nil {
		t.Fatal(err)
	}
	key, err := session.NewDigestKey(31, []byte("reference-fixture-container-key-0001"))
	if err != nil {
		t.Fatal(err)
	}
	c.Session.AccountSetHistory = true
	c.Session.AccountSets = &reference.SessionAccountSetConfiguration{Origin: identityhttp.Origin(origin), ContainerLifetime: time.Hour, ContainerKeys: []session.DigestKey{key}, MaximumSessions: maximum}
	bootstrap, err := session.NewDigestKey(32, []byte("reference-fixture-bootstrap-key-0001"))
	if err != nil {
		t.Fatal(err)
	}
	c.HTTPPreAuth.AccountSetBootstrapKey = &bootstrap
	c.HTTPSession.AccountSelection = true
	c.HTTPSession.AccountSessions = true
}

func openReferenceAccountSetBrowser(t *testing.T, ctx context.Context, client *http.Client, base, origin, audience string, bootstrap session.DigestKey) (sessionpg.AccountSetBrowser, *http.Cookie) {
	t.Helper()
	const cookieName = "__Host-identity-account-set"
	request := func(method, path, body string, cookies ...*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if err != nil || closeErr != nil || response.StatusCode != http.StatusOK || len(wire) > 16384 {
			t.Fatal("account-set bootstrap fixture request failed", response.StatusCode, err, closeErr)
		}
		return response, wire
	}
	response, wire := request(http.MethodPost, "/v1/session/preauth-issue", `{"method":"password"}`)
	var flow sessionhttp.PreAuthResponse
	if json.Unmarshal(wire, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" {
		t.Fatal("missing acknowledged original password flow")
	}
	var container *http.Cookie
	for _, candidate := range response.Cookies() {
		if candidate.Name == cookieName {
			if container != nil || !candidate.Secure || !candidate.HttpOnly || candidate.Path != "/" || candidate.Domain != "" || candidate.SameSite != http.SameSiteStrictMode || strings.Contains(string(wire), candidate.Value) {
				t.Fatal("pending container cookie lost host-only custody")
			}
			container = candidate
		}
	}
	if container == nil {
		t.Fatal("selected password bootstrap did not deliver original pending custody")
	}
	followup, _ := request(http.MethodPost, "/v1/session/preauth-issue", `{"method":"password"}`, container)
	for _, candidate := range followup.Cookies() {
		if candidate.Name == cookieName {
			t.Fatal("existing original browser custody was replaced or redelivered")
		}
	}
	_, wire = request(http.MethodGet, "/v1/session/get", "", container)
	var unauthenticated sessionhttp.GetResponse
	if json.Unmarshal(wire, &unauthenticated) != nil || unauthenticated.Authenticated || unauthenticated.Principal != nil {
		t.Fatal("a pending container authenticated without an original user session")
	}
	codec, err := sessionhttp.NewAccountSetBrowserCookieCodec(bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	presented, err := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	if err != nil {
		t.Fatal(err)
	}
	presented.AddCookie(container)
	scope := session.SessionSetScope{TenantID: otpTenant, Origin: origin, Audience: audience}
	custody, found, err := codec.Read(presented, scope)
	if err != nil || !found {
		t.Fatal("browser custody was not produced by its selected server scope", err)
	}
	scope.ContainerID = custody.ContainerID
	return sessionpg.AccountSetBrowser{Scope: scope, Credential: custody.Credential, Network: netip.MustParseAddr("192.0.2.129")}, container
}

func proveReferenceAccountSetOptOut(t *testing.T, ctx context.Context, enabled reference.StoreSet, retained reference.SessionAccountSetService, browser sessionpg.AccountSetBrowser, c reference.StoreConfiguration, deps reference.ReferenceDependencies, config reference.ReferenceConfig, workers []deliverypg.WorkerConfig) {
	t.Helper()
	if err := enabled.Close(ctx); err != nil {
		t.Fatal(err)
	}
	var unavailable identity.UnavailableError
	if _, err := retained.Enroll(ctx, sessionpg.EnrollAccountSetRequest{Browser: browser}); !errors.As(err, &unavailable) {
		t.Fatal("existing account-set handle survived graph closure", err)
	}
	disabled := *c.Session
	disabled.AccountSets = nil
	c.Session = &disabled
	preAuth := *c.HTTPPreAuth
	preAuth.AccountSetBootstrapKey = nil
	c.HTTPPreAuth = &preAuth
	httpSession := *c.HTTPSession
	httpSession.AccountSelection = false
	httpSession.AccountSessions = false
	c.HTTPSession = &httpSession
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal(err)
	}
	defer stores.Close(ctx)
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	work, err := reference.ComposeWorkers(stores, providers, workers...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, work)
	if err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("disabling account sets lost readiness on populated retained history", ready.Failures)
	}
	if selected, err := features.SessionAccountSets(); selected != nil || !errors.As(err, &unavailable) {
		t.Fatal("retaining the migration activated the disabled native owner", err)
	}
	doc := string(server.OpenAPI().JSON())
	if strings.Contains(doc, "__Host-identity-account-set") || strings.Contains(doc, "/v1/session/select-active") {
		t.Fatal("retained account-set history advertised a disabled bootstrap cookie")
	}
}

// proveReferenceAccountSetGenuineSessions consumes the existing HTTPS signup
// graph and its ordinary password/session owners. The caller composes the selected
// graph policy and supplies a fresh server-selected browser container;
// the scenario provisions members natively before testing the public selector.
func proveReferenceAccountSetGenuineSessions(t *testing.T, ctx context.Context, executor reference.SessionAccountSetService, browser sessionpg.AccountSetBrowser, container *http.Cookie, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	if executor == nil || client == nil || !strings.HasPrefix(base, "https://") || browser.Scope.Origin != origin || browser.Scope.TenantID != otpTenant {
		t.Fatal("genuine account sets require the configured HTTPS tenant and native owner")
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal("ordinary session owner unavailable", err)
	}
	transport := *client
	transport.Jar = nil
	transport.Timeout = 5 * time.Second
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	first := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "m38-account-set-first")
	second := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "m38-account-set-second")
	if first.user == second.user || first.sessionID == second.sessionID || first.csrf == second.csrf {
		t.Fatal("account switching requires two distinct genuine users and sessions")
	}
	member := func(human organizationTestHuman) sessionpg.AccountSetMemberRequest {
		t.Helper()
		if len(human.cookies) != 1 {
			t.Fatal("original ordinary browser cookie absent")
		}
		token, err := session.ParseToken(human.cookies[0].Value)
		if err != nil {
			t.Fatal("original browser credential invalid")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal("original ordinary cookie custody invalid")
		}
		csrf, err := session.ParseCSRFToken(human.csrf)
		if err != nil {
			t.Fatal("original browser synchronizer absent")
		}
		return sessionpg.AccountSetMemberRequest{Session: session.GetRequest{TenantID: otpTenant, Credential: credential}, CSRF: csrf}
	}
	firstMember, secondMember := member(first), member(second)
	readNative := func(request sessionpg.AccountSetMemberRequest) session.Session {
		t.Helper()
		result, err := sessions.Get(ctx, request.Session)
		if err != nil || result.ValidateAt(time.Now()) != nil {
			t.Fatal("original genuine session no longer admitted", err)
		}
		return result.Session
	}
	originalFirst, originalSecond := readNative(firstMember), readNative(secondMember)
	firstSpec, err := originalFirst.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	secondSpec, err := originalSecond.Bindings()
	if err != nil || firstSpec.TenantID != otpTenant || secondSpec.TenantID != otpTenant || firstSpec.UserID != first.user || secondSpec.UserID != second.user || firstSpec.FamilyID == secondSpec.FamilyID || firstSpec.Audience != browser.Scope.Audience || secondSpec.Audience != browser.Scope.Audience {
		t.Fatal("genuine originals lost independent same-tenant identity, family or audience")
	}
	assertOriginals := func() {
		t.Helper()
		for _, original := range []struct {
			request sessionpg.AccountSetMemberRequest
			session session.Session
		}{{firstMember, originalFirst}, {secondMember, originalSecond}} {
			current := readNative(original.request)
			now := time.Now()
			before, beforeErr := original.session.Lifetime(now)
			after, afterErr := current.Lifetime(now)
			if !reflect.DeepEqual(current, original.session) || beforeErr != nil || afterErr != nil || !after.ExpiresAt.Equal(before.ExpiresAt) || !after.AbsoluteExpiresAt.Equal(before.AbsoluteExpiresAt) {
				t.Fatal("account-set mutation changed original user/session/family, synchronizer, authority or deadlines")
			}
		}
	}
	key := func(label string) identity.IdempotencyKey {
		t.Helper()
		value, err := identity.NewIdempotencyKey([]byte("m38-reference-account-set-" + label))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	assertCommit := func(out sessionpg.AccountSetResult, before, after uint64) {
		t.Helper()
		if out.Replayed || out.Receipt.Outcome != identity.CommitOutcomeCommitted || out.Receipt.Feature == nil || out.Receipt.Feature.BeforeVersion != before || out.Receipt.Feature.AfterVersion != after {
			t.Fatal("account-set command lost its exact committed CAS transition")
		}
	}
	enrolled, err := executor.Enroll(ctx, sessionpg.EnrollAccountSetRequest{Browser: browser, Joining: firstMember, IdempotencyKey: key("enroll-first")})
	if err != nil {
		t.Fatal("first original enrollment failed", err)
	}
	assertCommit(enrolled, 0, 1)
	initial, err := enrolled.Set.Bindings()
	wantMembers := []session.SessionSetMember{{SessionID: firstSpec.SessionID, FamilyID: firstSpec.FamilyID, UserID: firstSpec.UserID, Slot: 1}}
	if err != nil || initial.Scope() != browser.Scope || initial.Version != 1 || initial.ActiveSessionID != firstSpec.SessionID || !reflect.DeepEqual(initial.Members, wantMembers) || !reflect.DeepEqual(enrolled.Session, originalFirst) || enrolled.ExpiresAt.IsZero() {
		t.Fatal("first enrollment replaced original session custody or locator")
	}
	appended, err := executor.Enroll(ctx, sessionpg.EnrollAccountSetRequest{Browser: browser, Current: firstMember, Joining: secondMember, ExpectedSetVersion: 1, IdempotencyKey: key("enroll-second")})
	if err != nil {
		t.Fatal("second genuine account enrollment failed", err)
	}
	assertCommit(appended, 1, 2)
	joined, err := appended.Set.Bindings()
	wantMembers = append(wantMembers, session.SessionSetMember{SessionID: secondSpec.SessionID, FamilyID: secondSpec.FamilyID, UserID: secondSpec.UserID, Slot: 2})
	if err != nil || joined.Scope() != browser.Scope || joined.Version != 2 || joined.ActiveSessionID != firstSpec.SessionID || !reflect.DeepEqual(joined.Members, wantMembers) || !reflect.DeepEqual(appended.Session, originalSecond) || !appended.ExpiresAt.Equal(enrolled.ExpiresAt) {
		t.Fatal("second enrollment changed active original, existing member or container deadline")
	}
	choose := sessionpg.SelectAccountSetRequest{Browser: browser, Current: firstMember, Target: secondMember, Selection: session.SelectActiveRequest{ContainerID: browser.Scope.ContainerID, TargetSessionID: secondSpec.SessionID, ExpectedSetVersion: 2, IdempotencyKey: key("select-second")}}
	for _, currentCSRF := range []bool{true, false} {
		bad := choose
		if currentCSRF {
			bad.Current.CSRF = secondMember.CSRF
		} else {
			bad.Target.CSRF = firstMember.CSRF
		}
		out, err := executor.SelectActive(ctx, bad)
		if !errors.Is(err, session.ErrSessionSetForbidden) || out.Receipt.Outcome == identity.CommitOutcomeCommitted || out.Set != (session.SessionSet{}) || out.Session != (session.Session{}) || !out.ExpiresAt.IsZero() {
			t.Fatal("foreign current/target synchronizer admitted selection or disclosed a result")
		}
		assertOriginals()
	}
	stale := choose
	stale.Selection.ExpectedSetVersion = 1
	stale.Selection.IdempotencyKey = key("stale-selection")
	if out, err := executor.SelectActive(ctx, stale); !errors.Is(err, session.ErrSessionSetConflict) || out.Receipt.Outcome == identity.CommitOutcomeCommitted || out.Set != (session.SessionSet{}) || out.Session != (session.Session{}) {
		t.Fatal("stale expected set version did not deny without a selection")
	}
	selected, err := executor.SelectActive(ctx, choose)
	if err != nil {
		t.Fatal("exact genuine target selection failed", err)
	}
	assertCommit(selected, 2, 3)
	active, err := selected.Set.Bindings()
	if err != nil || active.Scope() != browser.Scope || active.Version != 3 || active.ActiveSessionID != secondSpec.SessionID || !reflect.DeepEqual(active.Members, wantMembers) || !reflect.DeepEqual(selected.Session, originalSecond) || !selected.ExpiresAt.Equal(enrolled.ExpiresAt) {
		t.Fatal("selection changed members, returned another target or renewed the container")
	}
	replayed, err := executor.SelectActive(ctx, choose)
	if err != nil || !replayed.Replayed || !reflect.DeepEqual(replayed.Receipt, selected.Receipt) || replayed.Set != (session.SessionSet{}) || replayed.Session != (session.Session{}) || !replayed.ExpiresAt.IsZero() {
		t.Fatal("same-key retry changed the receipt or redelivered session/container material", err)
	}
	noOp := sessionpg.SelectAccountSetRequest{Browser: browser, Current: secondMember, Target: secondMember, Selection: session.SelectActiveRequest{ContainerID: browser.Scope.ContainerID, TargetSessionID: secondSpec.SessionID, ExpectedSetVersion: 3, IdempotencyKey: key("confirm-cas-after-retry")}}
	unchanged, err := executor.SelectActive(ctx, noOp)
	if err != nil {
		t.Fatal("same-key retry changed the durable CAS version", err)
	}
	assertCommit(unchanged, 3, 3)
	confirmed, err := unchanged.Set.Bindings()
	if err != nil || !reflect.DeepEqual(confirmed, active) || !reflect.DeepEqual(unchanged.Session, originalSecond) || !unchanged.ExpiresAt.Equal(enrolled.ExpiresAt) {
		t.Fatal("current-account selection changed the exact durable selection or its deadline")
	}
	// This crosses real HTTPS and the native journal. The fixture controls the
	// two original cookie slots because public enrollment is a separate profile.
	callSelection := func(caller, target organizationTestHuman, slot uint8, version uint64, requestKey, targetCSRF string) (int, map[string]any) {
		t.Helper()
		body := fmt.Sprintf(`{"containerID":%q,"targetSessionID":%q,"expectedSetVersion":%d}`, browser.Scope.ContainerID, target.sessionID, version)
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/select-active", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", requestKey)
		r.Header.Set("X-Account-Set-Caller-Slot", fmt.Sprint(slot))
		r.Header.Set("X-CSRF-Token", caller.csrf)
		r.Header.Set("X-Account-Set-Target-CSRF", targetCSRF)
		r.AddCookie(container)
		r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: first.cookies[0].Value})
		r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: second.cookies[0].Value})
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal("reference account selection failed", err)
		}
		defer response.Body.Close()
		var result map[string]any
		if json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&result) != nil || len(response.Cookies()) != 0 || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("selection did not return credential-free JSON", response.StatusCode)
		}
		return response.StatusCode, result
	}
	if status, _ := callSelection(second, first, 2, 3, "genuine-https-account-set-denied", second.csrf); status != http.StatusForbidden {
		t.Fatal("public selection accepted the wrong target synchronizer", status)
	}
	status, firstHTTP := callSelection(second, first, 2, 3, "genuine-https-account-set-first", first.csrf)
	if status != http.StatusOK || firstHTTP["sessionID"] != first.sessionID || firstHTTP["cookieSlot"] != float64(1) || firstHTTP["setVersion"] != float64(4) {
		t.Fatal("public selection did not choose the first original slot", status)
	}
	status, recovered := callSelection(second, first, 2, 3, "genuine-https-account-set-first", first.csrf)
	if status != http.StatusOK || len(recovered) != 2 || recovered["commitOutcome"] != "committed" || recovered["commandID"] != firstHTTP["commandID"] {
		t.Fatal("public retry lost the original caller or disclosed a fresh projection", status)
	}
	status, secondHTTP := callSelection(first, second, 1, 4, "genuine-https-account-set-second", second.csrf)
	if status != http.StatusOK || secondHTTP["sessionID"] != second.sessionID || secondHTTP["cookieSlot"] != float64(2) || secondHTTP["setVersion"] != float64(5) {
		t.Fatal("public selection did not return to the second original slot", status)
	}
	assertOriginals()
	callOriginal := func(method, path string, human organizationTestHuman, csrf string) (*http.Response, []byte) {
		t.Helper()
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("{}")
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set("X-CSRF-Token", csrf)
		}
		for _, cookie := range human.cookies {
			request.AddCookie(cookie)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("original reference session transport failed", err)
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("original reference session response lost bounded credential-free custody")
		}
		for _, secret := range []string{first.cookies[0].Value, first.csrf, second.cookies[0].Value, second.csrf} {
			if strings.Contains(string(wire), secret) {
				t.Fatal("original reference session response disclosed a credential")
			}
		}
		return response, wire
	}
	readHTTP := func(human organizationTestHuman, authenticated bool) {
		t.Helper()
		response, wire := callOriginal(http.MethodGet, "/v1/session/get", human, "")
		var got sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || len(response.Header.Values("Set-Cookie")) != 0 || json.Unmarshal(wire, &got) != nil || got.Authenticated != authenticated {
			t.Fatal("original ordinary cookie read lost its actual authentication state")
		}
		if authenticated && (got.Principal == nil || got.Principal.TenantID != otpTenant || got.Principal.UserID != human.user || got.Session == nil || got.Session.ID != human.sessionID) || !authenticated && (got.Principal != nil || got.Session != nil) {
			t.Fatal("original ordinary cookie read disclosed or substituted another identity")
		}
	}
	readHTTP(first, true)
	readHTTP(second, true)
	callSelected := func(method, path, csrf string, includeSecond bool) (*http.Response, []byte) {
		t.Helper()
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("{}")
		}
		r, err := http.NewRequestWithContext(ctx, method, base+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if method == http.MethodPost {
			r.Header.Set("Origin", origin)
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("X-CSRF-Token", csrf)
		}
		r.AddCookie(container)
		// A valid ordinary first-account cookie is deliberately ambient. It
		// must not silently authenticate or sign out once a set is selected.
		r.AddCookie(first.cookies[0])
		r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-1", Value: first.cookies[0].Value})
		if includeSecond {
			r.AddCookie(&http.Cookie{Name: "__Host-identity-account-slot-2", Value: second.cookies[0].Value})
		}
		res, err := transport.Do(r)
		if err != nil {
			t.Fatal("selected account transport failed", err)
		}
		wire, err := io.ReadAll(io.LimitReader(res.Body, 4097))
		closeErr := res.Body.Close()
		if err != nil || closeErr != nil || len(wire) > 4096 || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("selected account transport returned an invalid response", res.StatusCode)
		}
		return res, wire
	}
	assertSelected := func(withSecond bool, want organizationTestHuman) {
		t.Helper()
		response, wire := callSelected(http.MethodGet, "/v1/session/get", "", withSecond)
		var out sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &out) != nil || len(response.Cookies()) != 0 {
			t.Fatal("selected account read failed", response.StatusCode)
		}
		if want.user == "" {
			if out.Authenticated || out.Principal != nil || out.Session != nil {
				t.Fatal("read silently fell back to the surviving ordinary or slot cookie")
			}
			return
		}
		if !out.Authenticated || out.Principal == nil || out.Session == nil || out.Principal.UserID != want.user || out.Session.ID != want.sessionID {
			t.Fatal("selected account read authenticated the wrong session")
		}
	}
	assertSelected(true, second)
	response, _ := callSelected(http.MethodPost, "/v1/session/signout", first.csrf, true)
	if response.StatusCode != http.StatusForbidden || len(response.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("ambient first-account synchronizer signed out the selected account")
	}
	assertOriginals()
	response, wire := callSelected(http.MethodPost, "/v1/session/signout", second.csrf, true)
	var signedOut sessionhttp.SignOutResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &signedOut) != nil || !signedOut.SignedOut || signedOut.CommitOutcome != "committed" || len(response.Cookies()) != 1 || response.Cookies()[0].Name != "__Host-identity-account-slot-2" || response.Cookies()[0].MaxAge != -1 {
		t.Fatal("selected-account signout did not commit and clear only its slot", response.StatusCode)
	}
	assertSelected(false, organizationTestHuman{})
	status, restored := callSelection(first, first, 1, 5, "genuine-https-account-set-restore", first.csrf)
	if status != http.StatusOK || restored["sessionID"] != first.sessionID || restored["cookieSlot"] != float64(1) || restored["setVersion"] != float64(6) {
		t.Fatal("surviving original could not explicitly restore its own active slot", status)
	}
	assertSelected(false, first)
	readHTTP(second, false)
	readHTTP(first, true)
	if !reflect.DeepEqual(readNative(firstMember), originalFirst) {
		t.Fatal("selected-account signout changed the independent first original session")
	}
}
