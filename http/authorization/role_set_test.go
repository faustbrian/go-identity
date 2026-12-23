package authorizationhttp_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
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

type roleSetOwner struct {
	requests   []authorization.AdminUserRoleSetRequest
	admissions []session.AdminRoleSetAdmission
	out        authorization.AdminUserRoleSetResult
	err        error
}

func (o *roleSetOwner) AdminUserRoleSetWithAdmission(_ context.Context, r authorization.AdminUserRoleSetRequest, a session.AdminRoleSetAdmission) (authorization.AdminUserRoleSetResult, error) {
	o.requests, o.admissions = append(o.requests, r), append(o.admissions, a)
	if o.err != nil {
		return authorization.AdminUserRoleSetResult{}, o.err
	}
	return o.out, nil
}

type roleSetOwners struct{ owner *roleSetOwner }

func (o roleSetOwners) RoleSetOwner(tenant identity.TenantID) (authorizationhttp.RoleSetOwner, error) {
	if tenant != "tenant-a" {
		return nil, errors.New("unknown tenant")
	}
	return o.owner, nil
}

type adminRate struct {
	calls []string
	retry time.Duration
	err   error
}

func (r *adminRate) Configured() bool { return true }
func (r *adminRate) AdmitAuthorizationAdministration(_ context.Context, facts identityhttp.NetworkFacts, op string, user identity.UserID) (time.Duration, error) {
	r.calls = append(r.calls, op+"|"+string(facts.TenantID())+"|"+string(user))
	return r.retry, r.err
}

type roleSetFixture struct {
	now    time.Time
	wire   string
	csrf   string
	owner  *roleSetOwner
	rate   *adminRate
	config authorizationhttp.Config
}

func newRoleSetFixture(t *testing.T) *roleSetFixture {
	t.Helper()
	f := &roleSetFixture{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), owner: &roleSetOwner{}, rate: &adminRate{}}
	token, _ := session.NewToken(32)
	f.wire, _ = token.Reveal()
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	digest, _ := token.Digest(lookup, "tenant-a")
	b := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: b("global"), Tenant: b("tenant"), User: b("user"), Identifier: b("identifier"), Credential: b("credential"), SessionFamily: b("family"), Session: b("session"), Authorization: b("authorization"), Factor: session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/admin-a", Version: 7}}})
	if err != nil {
		t.Fatal(err)
	}
	// The primary stays fresh longer than the TOTP window, so the TOTP
	// confirmation is what ages out first.
	policy := session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 25 * time.Minute}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, policy)
	if err != nil {
		t.Fatal(err)
	}
	issued := f.now.Add(-time.Minute)
	primary := identity.CommandID("AwMDAwMDAwMDAwMDAwMDAw")
	spec := session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "admin-a", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: issued, LastActivityAt: issued,
		Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authentication.Proof{ID: authentication.ProofID(primary), Tenant: "tenant-a", Subject: "admin-a", Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: session.PasswordMFAPrimaryPurpose, Audience: "identity-service", IssuedAt: issued.Add(-4 * time.Minute), ExpiresAt: issued.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}}
	rememberSpec, _ := remember.Bindings()
	factor, err := session.NewMFAAuthentication(session.MFAAuthenticationSpec{CommandID: "BAQEBAQEBAQEBAQEBAQEBA", PrimaryCommandID: primary, ContinuationID: "BQUFBQUFBQUFBQUFBQUFBQ", ContinuationScopeDigest: [32]byte{1}, Method: "totp", FactorID: "BgYGBgYGBgYGBgYGBgYGBg", EnrollmentVersion: 1, FactorAuthorityVersion: 7, ContinuationVersion: 1, Remember: rememberSpec, VerifiedAt: issued, ValidUntil: issued.Add(time.Minute)})
	if err != nil {
		t.Fatal("factor", err)
	}
	csrfKey, err := session.NewCSRFKey(1, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	csrfToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	f.csrf, _ = csrfToken.Reveal()
	state, err := csrfToken.Digest(csrfKey, session.CSRFBinding{TenantID: "tenant-a", SessionID: "session-a", SessionVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSessionWithPasswordMFAAndCSRF(spec, factor, state)
	if err != nil {
		t.Fatal("record", err)
	}
	sessions, err := session.NewSessionService(sessionReader(func(_ context.Context, q session.SessionLookup) (session.SessionObservation, error) {
		return session.SessionObservation{Session: record, Current: authority, Active: true, ReadStartedAt: f.now, ValidUntil: f.now.Add(20 * time.Second)}, nil
	}), session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: testClock(func() time.Time { return f.now }), MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{lookup}})
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: cookieName, SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	f.config = authorizationhttp.Config{
		Network:  identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 2048, MaximumBodyBytes: 4096, MaximumDecodedBytes: 4096, MaximumFields: 32, MaximumDepth: 4}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "tenant.example", TenantID: "tenant-a"}}},
		Sessions: sessions, Cookie: cookie, Now: func() time.Time { return f.now }, MaximumDuration: 2 * time.Second,
		RoleSet: true, RoleSetOwners: roleSetOwners{f.owner}, AdminRate: f.rate, CSRFKey: csrfKey, TrustedOrigins: []identityhttp.Origin{"https://tenant.example"},
	}
	f.owner.out = authorization.AdminUserRoleSetResult{Decision: authorization.Decision{Outcome: authorization.Allow, Revision: 9}, Projection: authorization.SubjectProjection{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "user-b"}, Roles: []string{"reader"}, Revision: 2}, AuthorityVersion: 2}
	return f
}

func (f *roleSetFixture) handler(t *testing.T) http.Handler {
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

const roleSetBody = `{"user_id":"user-b","role_ids":["reader"],"permission_ids":[],"expected_version":1}`

func (f *roleSetFixture) request(body string) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/admin/user-role-set", strings.NewReader(body))
	r.Host = "tenant.example"
	r.RemoteAddr = "198.51.100.7:54321"
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://tenant.example")
	r.Header.Set("Idempotency-Key", "original-key")
	r.Header.Set("X-CSRF-Token", f.csrf)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: f.wire})
	return r
}

func TestRoleSetSendsTheSessionActorAndAdmissionToTheOwner(t *testing.T) {
	f := newRoleSetFixture(t)
	code, body, header := serve(t, f.handler(t), f.request(roleSetBody))
	if code != 200 || header.Get("Cache-Control") != "no-store" {
		t.Fatal("allowed role set", code, body)
	}
	wire, _ := json.Marshal(body)
	if string(wire) != `{"authority_version":2,"decision":{"outcome":"allow","revision":9},"projection":{"revision":2,"roles":["reader"],"statement_ids":[],"user_id":"user-b"}}` {
		t.Fatal("role set response", string(wire))
	}
	if len(f.owner.requests) != 1 {
		t.Fatal("owner not called once", len(f.owner.requests))
	}
	got := f.owner.requests[0]
	if got.Actor.ID != "admin-a" || got.Actor.Kind != authorization.SubjectUser || got.Target.ID != "user-b" || got.ExpectedVersion != 1 || len(got.RoleIDs) != 1 || got.RoleIDs[0] != "reader" || len(got.PermissionIDs) != 0 {
		t.Fatal("owner request", got)
	}
	if _, actor, ok := f.owner.admissions[0].Actor(); !ok || actor != "admin-a" || f.owner.admissions[0].Caller() == (session.Session{}) {
		t.Fatal("owner did not receive the prepared session admission")
	}
	intent, err := authorizationhttp.RoleSetIntent("tenant-a", got)
	if err != nil || f.owner.admissions[0].Intent() != intent {
		t.Fatal("admission not bound to the request the owner executes", err)
	}
	other := got
	other.ExpectedVersion = 2
	if moved, err := authorizationhttp.RoleSetIntent("tenant-a", other); err != nil || moved == intent {
		t.Fatal("intent does not distinguish another request", err)
	}
	if foreign, err := authorizationhttp.RoleSetIntent("tenant-b", got); err != nil || foreign == intent {
		t.Fatal("intent does not distinguish another tenant", err)
	}
	kind := got
	kind.Target.Kind = authorization.SubjectServiceAccount
	if _, err := authorizationhttp.RoleSetIntent("tenant-a", kind); err == nil {
		t.Fatal("intent accepted a non-user target kind")
	}
	if len(f.rate.calls) != 1 || f.rate.calls[0] != "identity.admin.user-role-set|tenant-a|admin-a" {
		t.Fatal("rate.admin not charged for the actor", f.rate.calls)
	}
}

func TestRoleSetAnswersAnExplicitDenyWithoutAProjection(t *testing.T) {
	f := newRoleSetFixture(t)
	f.owner.out = authorization.AdminUserRoleSetResult{Decision: authorization.Decision{Outcome: authorization.Deny, Revision: 9}}
	code, body, _ := serve(t, f.handler(t), f.request(roleSetBody))
	if wire, _ := json.Marshal(body); code != 200 || string(wire) != `{"decision":{"outcome":"deny","revision":9}}` {
		t.Fatal("deny response", code, string(wire))
	}
}

func TestRoleSetMapsOwnerFailures(t *testing.T) {
	for name, c := range map[string]struct {
		err  func(t *testing.T) error
		code int
		key  string
		want string
	}{
		"invalid":     {roleSetKind(authorization.AdminUserRoleSetInvalidInput), 400, "error", "invalid_request"},
		"refused":     {roleSetKind(authorization.AdminUserRoleSetUnauthenticated), 403, "error", "forbidden"},
		"forbidden":   {roleSetKind(authorization.AdminUserRoleSetForbidden), 403, "error", "forbidden"},
		"conflict":    {roleSetKind(authorization.AdminUserRoleSetConflict), 409, "error", "conflict"},
		"unavailable": {roleSetKind(authorization.AdminUserRoleSetUnavailable), 503, "error", "unavailable"},
		"moved": {func(t *testing.T) error {
			return fmt.Errorf("%w: %w", roleSetKind(authorization.AdminUserRoleSetConflict)(t), authorizationhttp.ErrCatalogRevisionMoved)
		}, 409, "error", "catalog_revision_moved"},
		"unknown": {func(t *testing.T) error {
			failure, err := authorization.NewAdminUserRoleSetError(authorization.AdminUserRoleSetUnknownCommit, 0, "AQEBAQEBAQEBAQEBAQEBAQ")
			if err != nil {
				t.Fatal(err)
			}
			return failure
		}, 202, "command_id", "AQEBAQEBAQEBAQEBAQEBAQ"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRoleSetFixture(t)
			f.owner.err = c.err(t)
			if code, body, _ := serve(t, f.handler(t), f.request(roleSetBody)); code != c.code || body[c.key] != c.want {
				t.Fatal("owner failure mapping", code, body)
			}
		})
	}
}

// An owner answer that fails validation, or an error outside the closed set,
// came after the command may have run, so it is an unknown commit, never a 503.
func TestRoleSetAnswersAnInvalidOwnerResultAsUnknown(t *testing.T) {
	f := newRoleSetFixture(t)
	f.owner.out.AuthorityVersion = 7
	if code, body, _ := serve(t, f.handler(t), f.request(roleSetBody)); code != 202 || body["commit_outcome"] != "unknown" || body["command_id"] != nil {
		t.Fatal("invalid owner result", code, body)
	}
	f = newRoleSetFixture(t)
	f.owner.err = errors.New("outside the closed set")
	if code, body, _ := serve(t, f.handler(t), f.request(roleSetBody)); code != 202 || body["commit_outcome"] != "unknown" {
		t.Fatal("foreign owner error", code, body)
	}
}

func roleSetKind(kind authorization.AdminUserRoleSetErrorKind) func(*testing.T) error {
	return func(t *testing.T) error {
		t.Helper()
		failure, err := authorization.NewAdminUserRoleSetError(kind, 0, "")
		if err != nil {
			t.Fatal(err)
		}
		return failure
	}
}

func TestRoleSetRefusesBadTransportBeforeTheOwner(t *testing.T) {
	for name, c := range map[string]struct {
		mutate func(*http.Request)
		body   string
		code   int
	}{
		"wrong-csrf":     {func(r *http.Request) { r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43)) }, roleSetBody, 403},
		"no-csrf":        {func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, roleSetBody, 403},
		"no-origin":      {func(r *http.Request) { r.Header.Del("Origin") }, roleSetBody, 403},
		"other-origin":   {func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }, roleSetBody, 403},
		"no-key":         {func(r *http.Request) { r.Header.Del("Idempotency-Key") }, roleSetBody, 400},
		"no-cookie":      {func(r *http.Request) { r.Header.Del("Cookie") }, roleSetBody, 403},
		"bearer":         {func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }, roleSetBody, 400},
		"query":          {func(r *http.Request) { r.URL.RawQuery = "x=1" }, roleSetBody, 400},
		"extra-field":    {nil, `{"user_id":"user-b","role_ids":[],"permission_ids":[],"expected_version":1,"actor":"x"}`, 400},
		"missing-field":  {nil, `{"user_id":"user-b","role_ids":[],"expected_version":1}`, 400},
		"null-roles":     {nil, `{"user_id":"user-b","role_ids":null,"permission_ids":[],"expected_version":1}`, 400},
		"unsorted-roles": {nil, `{"user_id":"user-b","role_ids":["reader","auditor"],"permission_ids":[],"expected_version":1}`, 400},
		"zero-version":   {nil, `{"user_id":"user-b","role_ids":[],"permission_ids":[],"expected_version":0}`, 400},
		"get":            {func(r *http.Request) { r.Method = http.MethodGet }, roleSetBody, 405},
		"unmapped-host":  {func(r *http.Request) { r.Host = "other.example" }, roleSetBody, 421},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRoleSetFixture(t)
			r := f.request(c.body)
			if c.mutate != nil {
				c.mutate(r)
			}
			if code, body, _ := serve(t, f.handler(t), r); code != c.code || len(f.owner.requests) != 0 {
				t.Fatal("bad transport reached the owner or mapped wrongly", code, body, len(f.owner.requests))
			}
		})
	}
}

func TestRoleSetEnforcesRateAdminBeforeTheOwner(t *testing.T) {
	f := newRoleSetFixture(t)
	f.rate.retry, f.rate.err = 2*time.Second, identityhttp.ErrRateLimited
	code, body, header := serve(t, f.handler(t), f.request(roleSetBody))
	if code != 429 || body["error"] != "rate_limited" || header.Get("Retry-After") != "2" || len(f.owner.requests) != 0 {
		t.Fatal("rate.admin not enforced before the owner", code, body, header)
	}
}

func TestRoleSetFeatureRequiresItsDependencies(t *testing.T) {
	for name, mutate := range map[string]func(*authorizationhttp.Config){
		"no-owners":  func(c *authorizationhttp.Config) { c.RoleSetOwners = nil },
		"no-rate":    func(c *authorizationhttp.Config) { c.AdminRate = nil },
		"no-key":     func(c *authorizationhttp.Config) { c.CSRFKey = session.CSRFKey{} },
		"no-origins": func(c *authorizationhttp.Config) { c.TrustedOrigins = nil },
	} {
		f := newRoleSetFixture(t)
		mutate(&f.config)
		if _, err := authorizationhttp.NewFeature(f.config); err == nil {
			t.Fatal("role set built without", name)
		}
	}
	f := newRoleSetFixture(t)
	feature, err := authorizationhttp.NewFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	_, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "test", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal("role set alone does not document", err)
	}
	if !strings.Contains(string(document.JSON()), "catalog_revision_moved") || !strings.Contains(string(document.JSON()), "AuthorizationAdminCookie") {
		t.Fatal("role set OpenAPI lacks its closed errors or cookie scheme")
	}
}

func TestRoleSetRefusesASessionOutsideTheAdministratorWriteProfile(t *testing.T) {
	f := newRoleSetFixture(t)
	// The TOTP was confirmed a minute ago; just inside its fifteen-minute
	// window the same session is admitted.
	f.now = f.now.Add(13 * time.Minute)
	if code, body, _ := serve(t, f.handler(t), f.request(roleSetBody)); code != 200 || len(f.owner.requests) != 1 {
		t.Fatal("fresh administrator session refused", code, body)
	}
	f.owner.requests, f.rate.calls = nil, nil
	// The TOTP confirmation is now fifteen minutes old: the session is still
	// valid, but no longer fresh enough to administer role sets.
	f.now = f.now.Add(time.Minute)
	code, body, _ := serve(t, f.handler(t), f.request(roleSetBody))
	if code != 403 || body["error"] != "forbidden" || len(f.owner.requests) != 0 || len(f.rate.calls) != 0 {
		t.Fatal("stale TOTP session reached the owner", code, body, len(f.owner.requests))
	}
}
