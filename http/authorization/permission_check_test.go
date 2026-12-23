package authorizationhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	authorizationhttp "github.com/faustbrian/go-identity/http/authorization"
	"github.com/faustbrian/go-identity/session"
)

const cookieName = "__Host-session"

type testClock func() time.Time

func (c testClock) Now() time.Time { return c() }

type sessionReader func(context.Context, session.SessionLookup) (session.SessionObservation, error)

func (r sessionReader) ObserveSession(ctx context.Context, q session.SessionLookup) (session.SessionObservation, error) {
	return r(ctx, q)
}

type fakeOwner struct {
	requests []authorization.AdminPermissionCheckRequest
	outcome  authorization.Outcome
	err      error
	// errs are returned first, one per call, before err applies.
	errs []error
}

func (o *fakeOwner) AdminPermissionCheck(_ context.Context, r authorization.AdminPermissionCheckRequest) (authorization.AdminPermissionCheckResult, error) {
	o.requests = append(o.requests, r)
	if len(o.errs) > 0 {
		err := o.errs[0]
		o.errs = o.errs[1:]
		if err != nil {
			return authorization.AdminPermissionCheckResult{}, err
		}
	} else if o.err != nil {
		return authorization.AdminPermissionCheckResult{}, o.err
	}
	return authorization.AdminPermissionCheckResult{Decision: authorization.Decision{Outcome: o.outcome, Revision: r.Context.PolicyRevision, Reason: "private-reason", MatchedPolicyIDs: []authorization.PolicyID{"private-policy"}}}, nil
}

func (o *fakeOwner) AdminUserRoleSet(context.Context, authorization.AdminUserRoleSetRequest) (authorization.AdminUserRoleSetResult, error) {
	return authorization.AdminUserRoleSetResult{}, errors.New("not used")
}

type owners struct{ owner *fakeOwner }

func (o owners) AuthorizationService(tenant identity.TenantID) (authorization.AuthorizationService, error) {
	if tenant != "tenant-a" {
		return nil, errors.New("unknown tenant")
	}
	return o.owner, nil
}

// revisions returns each value in turn, then repeats the last one.
type revisions struct{ values []authorization.Revision }

func (r *revisions) CurrentRevision(context.Context) (authorization.Revision, error) {
	current := r.values[0]
	if len(r.values) > 1 {
		r.values = r.values[1:]
	}
	return current, nil
}

type rate struct {
	calls []string
	retry time.Duration
	err   error
}

func (r *rate) Configured() bool { return true }
func (r *rate) Admit(_ context.Context, facts identityhttp.NetworkFacts, op string, user identity.UserID) (identityhttp.SafeRateResult, error) {
	r.calls = append(r.calls, op+"|"+string(facts.TenantID())+"|"+string(user))
	return identityhttp.SafeRateResult{Allowed: r.err == nil, RetryAfter: r.retry}, r.err
}

type fixture struct {
	now       time.Time
	wire      string
	inactive  bool
	owner     *fakeOwner
	rate      *rate
	revisions *revisions
	config    authorizationhttp.Config
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), owner: &fakeOwner{outcome: authorization.Allow}, rate: &rate{}, revisions: &revisions{values: []authorization.Revision{9}}}
	token, _ := session.NewToken(32)
	f.wire, _ = token.Reveal()
	key, _ := session.NewDigestKey(1, make([]byte, 32))
	digest, _ := token.Digest(key, "tenant-a")
	b := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: b("global"), Tenant: b("tenant"), User: b("user"), Identifier: b("identifier"), Credential: b("credential"), SessionFamily: b("family"), Session: b("session"), Authorization: b("authorization")})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSession(session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "admin-a", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: f.now.Add(-time.Minute), LastActivityAt: f.now.Add(-time.Minute), Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authentication.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant-a", Subject: "admin-a", Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity-service", IssuedAt: f.now.Add(-2 * time.Minute), ExpiresAt: f.now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := session.NewSessionService(sessionReader(func(_ context.Context, q session.SessionLookup) (session.SessionObservation, error) {
		if q.TenantID != "tenant-a" {
			t.Fatal("unmapped tenant reached session owner")
		}
		return session.SessionObservation{Session: record, Current: authority, Active: !f.inactive, ReadStartedAt: f.now, ValidUntil: f.now.Add(20 * time.Second)}, nil
	}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: testClock(func() time.Time { return f.now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: cookieName, SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	f.config = authorizationhttp.Config{
		Network:  identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 2048, MaximumBodyBytes: 4096, MaximumDecodedBytes: 4096, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}},
		Sessions: sessions, Cookie: cookie, Owners: owners{f.owner}, Revisions: f.revisions, SafeRate: f.rate,
		Now: func() time.Time { return f.now }, MaximumDuration: 2 * time.Second, PermissionCheck: true,
	}
	return f
}

func (f *fixture) handler(t *testing.T) http.Handler {
	t.Helper()
	feature, err := authorizationhttp.NewFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (f *fixture) request(target string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, target, nil)
	r.Host = "tenant.example"
	r.RemoteAddr = "198.51.100.7:54321"
	r.TLS = &tls.ConnectionState{}
	r.AddCookie(&http.Cookie{Name: cookieName, Value: f.wire})
	return r
}

const question = "/v1/admin/permission-check?subject_kind=user&subject_id=user-b&action=document.read&resource_type=document&resource_id=doc-1"

func serve(t *testing.T, h http.Handler, r *http.Request) (int, map[string]any, http.Header) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal("non-JSON response", w.Code, w.Body.String())
	}
	return w.Code, body, w.Header()
}

func TestPermissionCheckAsksAsTheSessionActorAndReturnsOnlyTheDecision(t *testing.T) {
	f := newFixture(t)
	h := f.handler(t)
	code, body, header := serve(t, h, f.request(question+"&revision=9"))
	if code != 200 || header.Get("Cache-Control") != "no-store" {
		t.Fatal("allowed check", code, body)
	}
	wire, _ := json.Marshal(body)
	if string(wire) != `{"decision":{"outcome":"allow","revision":9}}` {
		t.Fatal("response carries more than the decision", string(wire))
	}
	if len(f.owner.requests) != 1 {
		t.Fatal("owner not called once", len(f.owner.requests))
	}
	got := f.owner.requests[0]
	if got.Actor.Kind != authorization.SubjectUser || got.Actor.ID != "admin-a" || got.Context.PolicyRevision != 9 ||
		got.Context.Request.Tenant != "tenant-a" || got.Context.Request.Subject.ID != "user-b" || got.Context.Request.Action != "document.read" ||
		got.Context.Request.Resource.Type != "document" || got.Context.Request.Resource.ID != "doc-1" || !got.Context.Request.Environment.Time.Equal(f.now) {
		t.Fatal("owner question", got)
	}
	if len(f.rate.calls) != 1 || f.rate.calls[0] != "identity.admin.permission-check|tenant-a|admin-a" {
		t.Fatal("rate.safe not charged for the actor", f.rate.calls)
	}
	f.owner.outcome = authorization.Deny
	if code, body, _ := serve(t, h, f.request(question)); code != 200 || body["decision"].(map[string]any)["outcome"] != "deny" || body["decision"].(map[string]any)["revision"] != float64(9) {
		t.Fatal("omitted revision not filled with the current one", code, body)
	}
	if f.owner.requests[1].Context.PolicyRevision != 9 {
		t.Fatal("current revision not asked", f.owner.requests[1].Context.PolicyRevision)
	}
}

func TestPermissionCheckMapsOwnerRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		kind authorization.AdminPermissionCheckErrorKind
		code int
		wire string
	}{
		"forbidden":   {authorization.AdminPermissionCheckForbidden, 403, "forbidden"},
		"invalid":     {authorization.AdminPermissionCheckInvalidInput, 400, "invalid_request"},
		"unavailable": {authorization.AdminPermissionCheckUnavailable, 503, "unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			failure, err := authorization.NewAdminPermissionCheckError(c.kind, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.owner.err = failure
			// An explicit revision keeps the race retry out of this mapping.
			if code, body, _ := serve(t, f.handler(t), f.request(question+"&revision=9")); code != c.code || body["error"] != c.wire || len(body) != 1 {
				t.Fatal("owner refusal mapping", code, body)
			}
		})
	}
}

func TestPermissionCheckRejectsBadTransportBeforeTheOwner(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*http.Request)
		code   int
	}{
		"no-cookie":       {func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		"bearer":          {func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, 400},
		"idempotency-key": {func(r *http.Request) { r.Header.Set("Idempotency-Key", "k") }, 400},
		"unknown-field":   {func(r *http.Request) { r.URL.RawQuery += "&group=admins" }, 400},
		"missing-field": {func(r *http.Request) {
			r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "action=document.read&", "", 1)
		}, 400},
		"duplicate-field": {func(r *http.Request) { r.URL.RawQuery += "&subject_id=user-c" }, 400},
		"zero-revision":   {func(r *http.Request) { r.URL.RawQuery += "&revision=0" }, 400},
		"padded-revision": {func(r *http.Request) { r.URL.RawQuery += "&revision=09" }, 400},
		"unmapped-host":   {func(r *http.Request) { r.Host = "other.example" }, 421},
		"plaintext":       {func(r *http.Request) { r.TLS = nil }, 400},
		"post":            {func(r *http.Request) { r.Method = http.MethodPost }, 405},
		"cross-site":      {func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }, 403},
		"navigation":      {func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "navigate") }, 403},
		"bad-subject-kind": {func(r *http.Request) {
			r.URL.RawQuery = strings.Replace(r.URL.RawQuery, "subject_kind=user", "subject_kind=robot", 1)
		}, 400},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			r := f.request(question)
			c.mutate(r)
			if code, body, _ := serve(t, f.handler(t), r); code != c.code || len(f.owner.requests) != 0 {
				t.Fatal("bad transport reached the owner or mapped wrongly", code, body, len(f.owner.requests))
			}
		})
	}
}

func TestPermissionCheckRefusesInactiveSessionsAndRateLimits(t *testing.T) {
	f := newFixture(t)
	f.inactive = true
	if code, _, _ := serve(t, f.handler(t), f.request(question)); code != 403 || len(f.owner.requests) != 0 || len(f.rate.calls) != 0 {
		t.Fatal("inactive session admitted", code)
	}
	f = newFixture(t)
	f.rate.retry, f.rate.err = 3*time.Second, identityhttp.ErrRateLimited
	code, body, header := serve(t, f.handler(t), f.request(question))
	if code != 429 || body["error"] != "rate_limited" || header.Get("Retry-After") != "3" || len(f.owner.requests) != 0 {
		t.Fatal("rate limit not enforced before the owner", code, body, header)
	}
	f = newFixture(t)
	f.rate.err = errors.New("private backend")
	if code, body, _ := serve(t, f.handler(t), f.request(question)); code != 503 || body["error"] != "unavailable" || len(f.owner.requests) != 0 {
		t.Fatal("rate failure did not fail closed", code, body)
	}
}

func TestNewFeatureRequiresEveryDependency(t *testing.T) {
	for name, mutate := range map[string]func(*authorizationhttp.Config){
		"no-route":     func(c *authorizationhttp.Config) { c.PermissionCheck = false },
		"no-sessions":  func(c *authorizationhttp.Config) { c.Sessions = nil },
		"no-owners":    func(c *authorizationhttp.Config) { c.Owners = nil },
		"no-revisions": func(c *authorizationhttp.Config) { c.Revisions = nil },
		"no-rate":      func(c *authorizationhttp.Config) { c.SafeRate = nil },
		"no-clock":     func(c *authorizationhttp.Config) { c.Now = nil },
		"no-cookie":    func(c *authorizationhttp.Config) { c.Cookie = session.CookiePolicy{} },
		"long":         func(c *authorizationhttp.Config) { c.MaximumDuration = time.Minute },
	} {
		f := newFixture(t)
		mutate(&f.config)
		if _, err := authorizationhttp.NewFeature(f.config); err == nil {
			t.Fatal("feature built without", name)
		}
	}
}

func permissionCheckKind(t *testing.T, kind authorization.AdminPermissionCheckErrorKind) error {
	t.Helper()
	failure, err := authorization.NewAdminPermissionCheckError(kind, 0)
	if err != nil {
		t.Fatal(err)
	}
	return failure
}

func TestPermissionCheckAllowsSameOriginFetchMetadata(t *testing.T) {
	f := newFixture(t)
	r := f.request(question)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	if code, body, _ := serve(t, f.handler(t), r); code != 200 {
		t.Fatal("same-origin fetch refused", code, body)
	}
}

func TestPermissionCheckRetriesAFilledRevisionOnceAfterARace(t *testing.T) {
	f := newFixture(t)
	// The catalog moved between filling the revision and the owner's compare.
	f.revisions.values = []authorization.Revision{9, 10}
	f.owner.errs = []error{permissionCheckKind(t, authorization.AdminPermissionCheckInvalidInput)}
	code, body, _ := serve(t, f.handler(t), f.request(question))
	if code != 200 || body["decision"].(map[string]any)["revision"] != float64(10) || len(f.owner.requests) != 2 || f.owner.requests[1].Context.PolicyRevision != 10 {
		t.Fatal("filled revision not retried at the new current one", code, body, len(f.owner.requests))
	}
	// The catalog moved twice: still well formed, so 409, not 400.
	f = newFixture(t)
	f.revisions.values = []authorization.Revision{9, 10, 11}
	f.owner.err = permissionCheckKind(t, authorization.AdminPermissionCheckInvalidInput)
	if code, body, _ := serve(t, f.handler(t), f.request(question)); code != 409 || body["error"] != "revision_conflict" || len(f.owner.requests) != 2 {
		t.Fatal("a repeated race on a well-formed request was not a 409", code, body, len(f.owner.requests))
	}
	// The catalog did not move: the refusal is about the question, so 400.
	f = newFixture(t)
	f.owner.err = permissionCheckKind(t, authorization.AdminPermissionCheckInvalidInput)
	if code, body, _ := serve(t, f.handler(t), f.request(question)); code != 400 || body["error"] != "invalid_request" || len(f.owner.requests) != 1 {
		t.Fatal("an unmoved revision was retried or mapped to 409", code, body, len(f.owner.requests))
	}
	f = newFixture(t)
	f.owner.err = permissionCheckKind(t, authorization.AdminPermissionCheckInvalidInput)
	if code, body, _ := serve(t, f.handler(t), f.request(question+"&revision=8")); code != 400 || len(f.owner.requests) != 1 {
		t.Fatal("an explicit stale revision was retried", code, body, len(f.owner.requests))
	}
}

func TestPermissionCheckRetriesUnavailableOnce(t *testing.T) {
	f := newFixture(t)
	f.owner.errs = []error{permissionCheckKind(t, authorization.AdminPermissionCheckUnavailable)}
	if code, body, _ := serve(t, f.handler(t), f.request(question)); code != 200 || len(f.owner.requests) != 2 {
		t.Fatal("unavailable answer not rerun once", code, body, len(f.owner.requests))
	}
	f = newFixture(t)
	f.owner.err = permissionCheckKind(t, authorization.AdminPermissionCheckUnavailable)
	if code, body, _ := serve(t, f.handler(t), f.request(question)); code != 503 || len(f.owner.requests) != 2 {
		t.Fatal("unavailable retried more than once or not mapped to 503", code, body, len(f.owner.requests))
	}
	f = newFixture(t)
	f.owner.err = permissionCheckKind(t, authorization.AdminPermissionCheckForbidden)
	if code, _, _ := serve(t, f.handler(t), f.request(question)); code != 403 || len(f.owner.requests) != 1 {
		t.Fatal("a definite refusal was retried", code, len(f.owner.requests))
	}
}

func TestPermissionCheckDocumentsItsQueryAndClosedResponse(t *testing.T) {
	f := newFixture(t)
	feature, err := authorizationhttp.NewFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	_, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "test", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(document.JSON(), &doc); err != nil {
		t.Fatal(err)
	}
	get := doc["paths"].(map[string]any)["/v1/admin/permission-check"].(map[string]any)["get"].(map[string]any)
	names := map[string]bool{}
	for _, p := range get["parameters"].([]any) {
		names[p.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{"subject_kind", "subject_id", "action", "resource_type", "resource_id", "revision"} {
		if !names[want] {
			t.Fatal("OpenAPI lacks query parameter", want, names)
		}
	}
	if _, ok := get["responses"].(map[string]any)["409"]; !ok {
		t.Fatal("OpenAPI lacks the revision conflict response")
	}
	if !strings.Contains(string(document.JSON()), "AuthorizationAdminCookie") {
		t.Fatal("OpenAPI lacks the cookie security scheme")
	}
}
