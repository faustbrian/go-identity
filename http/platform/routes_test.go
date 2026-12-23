package platformhttp_test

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
	platformhttp "github.com/faustbrian/go-identity/http/platform"
	"github.com/faustbrian/go-identity/session"
)

const (
	cookieName = "__Host-session"
	statementA = authorization.StatementID("AQEBAQEBAQEBAQEBAQEBAQ")
)

type testClock func() time.Time

func (c testClock) Now() time.Time { return c() }

type sessionReader func(context.Context, session.SessionLookup) (session.SessionObservation, error)

func (r sessionReader) ObserveSession(ctx context.Context, q session.SessionLookup) (session.SessionObservation, error) {
	return r(ctx, q)
}

// owner records every call and answers with err, or a fixed result.
type owner struct {
	requests   []platformhttp.Request
	admissions []session.PlatformAdminAdmission
	err        error
	deletion   platformhttp.DeletionResult
}

func (o *owner) record(r platformhttp.Request, a session.PlatformAdminAdmission) {
	o.requests, o.admissions = append(o.requests, r), append(o.admissions, a)
}

func statementResult(id authorization.StatementID, version uint64) platformhttp.StatementResult {
	return platformhttp.StatementResult{Statement: authorization.VersionedPermissionStatement{StatementID: id, Version: version, Statement: authorization.PermissionStatement{PermissionID: authorization.PermissionID(id), ResourceType: "billing.invoice", Action: "invoice.read"}}, PolicyVersion: 4}
}

func (o *owner) CreateStatement(_ context.Context, r platformhttp.StatementCreate, a session.PlatformAdminAdmission) (platformhttp.StatementResult, error) {
	o.record(r, a)
	if o.err != nil {
		return platformhttp.StatementResult{}, o.err
	}
	return statementResult(statementA, 1), nil
}

func (o *owner) UpdateStatement(_ context.Context, r platformhttp.StatementUpdate, a session.PlatformAdminAdmission) (platformhttp.StatementResult, error) {
	o.record(r, a)
	if o.err != nil {
		return platformhttp.StatementResult{}, o.err
	}
	out := statementResult(r.StatementID, r.ExpectedVersion+1)
	out.AffectedRoles = []authorization.RoleID{"billing.reader"}
	return out, nil
}

func (o *owner) DeleteStatement(_ context.Context, r platformhttp.StatementDelete, a session.PlatformAdminAdmission) (platformhttp.DeletionResult, error) {
	o.record(r, a)
	return o.deletion, o.err
}

func (o *owner) CreateRole(_ context.Context, r platformhttp.RoleCreate, a session.PlatformAdminAdmission) (platformhttp.RoleResult, error) {
	o.record(r, a)
	if o.err != nil {
		return platformhttp.RoleResult{}, o.err
	}
	return platformhttp.RoleResult{Role: authorization.Role{RoleID: r.RoleID, Name: r.Name, StatementIDs: r.StatementIDs, Version: 1}, PolicyVersion: 5}, nil
}

func (o *owner) UpdateRole(_ context.Context, r platformhttp.RoleUpdate, a session.PlatformAdminAdmission) (platformhttp.RoleResult, error) {
	o.record(r, a)
	if o.err != nil {
		return platformhttp.RoleResult{}, o.err
	}
	return platformhttp.RoleResult{Role: authorization.Role{RoleID: r.RoleID, Name: r.Name, StatementIDs: r.StatementIDs, Version: r.ExpectedVersion + 1}, Impact: &platformhttp.RoleImpact{AddedStatements: r.StatementIDs, RemovedStatements: []authorization.StatementID{}, Assignments: 3}, PolicyVersion: 6}, nil
}

func (o *owner) DeleteRole(_ context.Context, r platformhttp.RoleDelete, a session.PlatformAdminAdmission) (platformhttp.DeletionResult, error) {
	o.record(r, a)
	return o.deletion, o.err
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

type fixture struct {
	now    time.Time
	wire   string
	csrf   string
	owner  *owner
	rate   *adminRate
	config platformhttp.Config
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), owner: &owner{deletion: platformhttp.DeletionResult{Phase: "retiring", PolicyVersion: 7}}, rate: &adminRate{}}
	token, _ := session.NewToken(32)
	f.wire, _ = token.Reveal()
	lookup, _ := session.NewDigestKey(1, make([]byte, 32))
	digest, _ := token.Digest(lookup, "control-plane")
	b := func(key string) session.AuthorityBinding { return session.AuthorityBinding{ScopeKey: key, Version: 1} }
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{Global: b("global"), Tenant: b("tenant"), User: b("user"), Identifier: b("identifier"), Credential: b("credential"), SessionFamily: b("family"), Session: b("session"), Authorization: b("authorization"), Factor: session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor/root", Version: 7}}})
	if err != nil {
		t.Fatal(err)
	}
	policy := session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 25 * time.Minute}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, policy)
	if err != nil {
		t.Fatal(err)
	}
	issued := f.now.Add(-time.Minute)
	primary := identity.CommandID("AwMDAwMDAwMDAwMDAwMDAw")
	spec := session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "control-plane", UserID: "root", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: digest, IssuedAt: issued, LastActivityAt: issued,
		Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: authentication.Proof{ID: authentication.ProofID(primary), Tenant: "control-plane", Subject: "root", Method: "password", Assurance: authentication.AssuranceSingleFactor, Purpose: session.PasswordMFAPrimaryPurpose, Audience: "identity-service", IssuedAt: issued.Add(-4 * time.Minute), ExpiresAt: issued.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}}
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
	state, err := csrfToken.Digest(csrfKey, session.CSRFBinding{TenantID: "control-plane", SessionID: "session-a", SessionVersion: 1})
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
	f.config = platformhttp.Config{
		Network:  identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 32768, MaximumURLBytes: 2048, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 64, MaximumDepth: 6}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "admin.example", TenantID: "control-plane"}, {Host: "tenant.example", TenantID: "tenant-a"}}},
		Sessions: sessions, Cookie: cookie, Now: func() time.Time { return f.now }, MaximumDuration: 2 * time.Second, ControlPlaneTenantID: "control-plane",
		Owner: f.owner, AdminRate: f.rate, CSRFKey: csrfKey, TrustedOrigins: []identityhttp.Origin{"https://admin.example", "https://tenant.example"},
	}
	return f
}

func (f *fixture) handler(t *testing.T) http.Handler {
	t.Helper()
	feature, err := platformhttp.NewFeature(f.config)
	if err != nil {
		t.Fatal(err)
	}
	h, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (f *fixture) request(path, body string, keyed bool) *http.Request {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
	r.Host = "admin.example"
	r.RemoteAddr = "198.51.100.7:54321"
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://admin.example")
	if keyed {
		r.Header.Set("Idempotency-Key", "original-key")
	}
	r.Header.Set("X-CSRF-Token", f.csrf)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: f.wire})
	return r
}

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

const statementBody = `{"statement":{"resource_type":"billing.invoice","action":"invoice.read","conditions":[{"attribute":"subject.mfa","operator":"equal","value":{"kind":"bool","bool":true}},{"attribute":"subject.since","operator":"greater","value":{"kind":"time","string":"2026-01-01T00:00:00Z"}}]}}`

type routeCase struct {
	path  string
	body  string
	keyed bool
}

var routes = map[string]routeCase{
	"statement create": {"/v1/platform/permission-statement/create", statementBody, true},
	"statement update": {"/v1/platform/permission-statement/update", `{"statement_id":"AQEBAQEBAQEBAQEBAQEBAQ","expected_version":1,` + statementBody[1:], true},
	"statement delete": {"/v1/platform/permission-statement/delete", `{"statement_id":"AQEBAQEBAQEBAQEBAQEBAQ","expected_version":1,"detach_from_roles":true}`, false},
	"role create":      {"/v1/platform/role/create", `{"role_id":"billing.reader","name":"Billing reader","statement_ids":["AQEBAQEBAQEBAQEBAQEBAQ"]}`, true},
	"role update":      {"/v1/platform/role/update", `{"role_id":"billing.reader","expected_version":1,"name":"Readers","statement_ids":[]}`, true},
	"role delete":      {"/v1/platform/role/delete", `{"role_id":"billing.reader","expected_version":1,"replacement_role_id":""}`, false},
}

func TestEveryRouteSendsTheSessionActorAndABoundAdmission(t *testing.T) {
	for name, c := range routes {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			code, body, header := serve(t, f.handler(t), f.request(c.path, c.body, c.keyed))
			if code != 200 || header.Get("Cache-Control") != "no-store" || body["policy_version"] == nil {
				t.Fatal("route", code, body)
			}
			if len(f.owner.requests) != 1 {
				t.Fatal("owner not called once", len(f.owner.requests))
			}
			request, admission := f.owner.requests[0], f.owner.admissions[0]
			if _, actor, ok := admission.Actor(); !ok || actor != "root" {
				t.Fatal("admission actor", actor)
			}
			intent, err := platformhttp.RequestIntent("control-plane", request)
			if err != nil || admission.Intent() != intent {
				t.Fatal("admission not bound to the request the owner executes", err)
			}
			if foreign, _ := platformhttp.RequestIntent("tenant-a", request); foreign == intent {
				t.Fatal("intent ignores the tenant")
			}
			if len(f.rate.calls) != 1 || !strings.HasSuffix(f.rate.calls[0], "|control-plane|root") {
				t.Fatal("rate.admin not charged for the actor", f.rate.calls)
			}
		})
	}
}

func TestStatementCreateDecodesTheTypedBody(t *testing.T) {
	f := newFixture(t)
	code, body, _ := serve(t, f.handler(t), f.request(routes["statement create"].path, statementBody, true))
	if code != 200 {
		t.Fatal(code, body)
	}
	got := f.owner.requests[0].(platformhttp.StatementCreate)
	if got.Actor.ID != "root" || got.Statement.PermissionID != "" || got.Statement.ResourceType != "billing.invoice" || len(got.Statement.Conditions) != 2 || got.Statement.Conditions[1].Operator != authorization.ConditionOperatorGreater {
		t.Fatal("decoded statement", got)
	}
	when, ok := got.Statement.Conditions[1].Value.Time()
	if !ok || !when.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("decoded time operand", when)
	}
	wire, _ := json.Marshal(body)
	if string(wire) != `{"policy_version":4,"statement":{"action":"invoice.read","conditions":[],"resource_type":"billing.invoice","statement_id":"AQEBAQEBAQEBAQEBAQEBAQ","version":1}}` {
		t.Fatal("statement response", string(wire))
	}
	other := got
	other.Statement.Action = "invoice.write"
	if a, _ := platformhttp.RequestIntent("control-plane", got); a == mustIntent(t, other) {
		t.Fatal("intent ignores the statement body")
	}
}

func mustIntent(t *testing.T, r platformhttp.Request) [32]byte {
	t.Helper()
	intent, err := platformhttp.RequestIntent("control-plane", r)
	if err != nil {
		t.Fatal(err)
	}
	return intent
}

func TestRoutesRefuseBadTransportBeforeTheOwner(t *testing.T) {
	for name, mutate := range map[string]func(r *http.Request) *http.Request{
		"keyed without key": func(r *http.Request) *http.Request { r.Header.Del("Idempotency-Key"); return r },
		"other tenant host": func(r *http.Request) *http.Request {
			r.Host = "tenant.example"
			r.Header.Set("Origin", "https://tenant.example")
			return r
		},
		"cross origin":  func(r *http.Request) *http.Request { r.Header.Set("Origin", "https://evil.example"); return r },
		"no csrf token": func(r *http.Request) *http.Request { r.Header.Del("X-CSRF-Token"); return r },
		"authorization": func(r *http.Request) *http.Request { r.Header.Set("Authorization", "Bearer x"); return r },
		"query string":  func(r *http.Request) *http.Request { r.URL.RawQuery = "a=1"; return r },
		"plain http":    func(r *http.Request) *http.Request { r.TLS = nil; return r },
		"no cookie":     func(r *http.Request) *http.Request { r.Header.Del("Cookie"); return r },
		"wrong method":  func(r *http.Request) *http.Request { r.Method = http.MethodPut; return r },
		"unknown field": func(r *http.Request) *http.Request {
			return replaceBody(r, `{"statement":{"resource_type":"x","action":"y","conditions":[]},"extra":1}`)
		},
		"bad operator": func(r *http.Request) *http.Request {
			return replaceBody(r, strings.Replace(statementBody, `"greater"`, `"between"`, 1))
		},
		"bad value kind": func(r *http.Request) *http.Request {
			return replaceBody(r, strings.Replace(statementBody, `"kind":"bool"`, `"kind":"blob"`, 1))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			code, body, _ := serve(t, f.handler(t), mutate(f.request(routes["statement create"].path, statementBody, true)))
			if code < 400 || code == 503 || len(f.owner.requests) != 0 || len(f.rate.calls) != 0 && code != 403 {
				t.Fatal("bad transport reached the owner", code, body, len(f.owner.requests))
			}
		})
	}
	f := newFixture(t)
	if code, _, _ := serve(t, f.handler(t), f.request(routes["role delete"].path, routes["role delete"].body, true)); code != 400 || len(f.owner.requests) != 0 {
		t.Fatal("delete with an Idempotency-Key admitted", code)
	}
	if code, _, _ := serve(t, f.handler(t), f.request(routes["statement create"].path, statementBody, true)); code != 200 {
		t.Fatal("control request failed", code)
	}
}

func replaceBody(r *http.Request, body string) *http.Request {
	out := r.Clone(r.Context())
	out.Body = http.NoBody
	out.Body = httptestBody(body)
	out.ContentLength = int64(len(body))
	return out
}

func httptestBody(body string) *readCloser { return &readCloser{strings.NewReader(body)} }

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }

func TestRoutesRequireTheFreshAdministratorBound(t *testing.T) {
	f := newFixture(t)
	// The TOTP confirmation is one minute old; a 30 second bound refuses it.
	f.config.FreshAdminMaximumAge = 30 * time.Second
	if code, body, _ := serve(t, f.handler(t), f.request(routes["role create"].path, routes["role create"].body, true)); code != 403 || len(f.owner.requests) != 0 {
		t.Fatal("stale administrator admitted under the deployment bound", code, body)
	}
	f.config.FreshAdminMaximumAge = 2 * time.Minute
	if code, body, _ := serve(t, f.handler(t), f.request(routes["role create"].path, routes["role create"].body, true)); code != 200 {
		t.Fatal("administrator inside the bound refused", code, body)
	}
	f.config.FreshAdminMaximumAge = 16 * time.Minute
	if _, err := platformhttp.NewFeature(f.config); err == nil {
		t.Fatal("bound past fifteen minutes accepted")
	}
}

func TestRoutesMapOwnerFailures(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		code int
		key  string
		want string
	}{
		"invalid":         {identity.InvalidInputError{Field: "x"}, 400, "error", "invalid_request"},
		"forbidden":       {identity.ForbiddenError{}, 403, "error", "forbidden"},
		"session refused": {fmt.Errorf("%w: %w", identity.ForbiddenError{}, platformhttp.ErrSessionRefused), 403, "error", "forbidden"},
		"conflict":        {identity.ConflictError{}, 409, "error", "conflict"},
		"catalog moved":   {fmt.Errorf("%w: %w", identity.ConflictError{}, platformhttp.ErrCatalogMoved), 409, "error", "catalog_moved"},
		"actor moved":     {fmt.Errorf("%w: %w", identity.ConflictError{}, platformhttp.ErrActorMoved), 409, "error", "actor_moved"},
		"configuration":   {fmt.Errorf("%w: %w", identity.UnavailableError{}, platformhttp.ErrConfiguration), 503, "error", "configuration_error"},
		"unavailable":     {identity.UnavailableError{}, 503, "error", "unavailable"},
		"cancelled":       {identity.CancelledError{}, 503, "error", "unavailable"},
		"unknown":         {identity.UnknownCommitError{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}, 202, "command_id", "AQEBAQEBAQEBAQEBAQEBAQ"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.owner.err = c.err
			if code, body, _ := serve(t, f.handler(t), f.request(routes["role update"].path, routes["role update"].body, true)); code != c.code || body[c.key] != c.want {
				t.Fatal("owner failure mapping", code, body)
			}
		})
	}
}

func TestDeleteStopKeepsItsProgress(t *testing.T) {
	f := newFixture(t)
	f.owner.deletion = platformhttp.DeletionResult{Phase: "draining", Holders: 4, Rewritten: 3, BlockedTenants: 1, DrainBlock: "receipt_policy", PolicyVersion: 7}
	f.owner.err = errors.Join(identity.UnavailableError{}, platformhttp.ErrConfiguration)
	code, body, _ := serve(t, f.handler(t), f.request(routes["role delete"].path, routes["role delete"].body, false))
	progress, _ := body["progress"].(map[string]any)
	if code != 503 || body["error"] != "configuration_error" || progress["rewritten"] != float64(3) || progress["drain_block"] != "receipt_policy" {
		t.Fatal("stopped delete step", code, body)
	}
}

func TestNewFeatureRequiresEveryDependency(t *testing.T) {
	f := newFixture(t)
	for name, mutate := range map[string]func(c *platformhttp.Config){
		"sessions":      func(c *platformhttp.Config) { c.Sessions = nil },
		"owner":         func(c *platformhttp.Config) { c.Owner = nil },
		"rate":          func(c *platformhttp.Config) { c.AdminRate = nil },
		"control plane": func(c *platformhttp.Config) { c.ControlPlaneTenantID = "" },
		"origins":       func(c *platformhttp.Config) { c.TrustedOrigins = nil },
		"clock":         func(c *platformhttp.Config) { c.Now = nil },
		"negative age":  func(c *platformhttp.Config) { c.FreshAdminMaximumAge = -time.Second },
	} {
		c := f.config
		mutate(&c)
		if _, err := platformhttp.NewFeature(c); err == nil {
			t.Fatal("feature built without", name)
		}
	}
}

func TestOtherTenantHostIsMisdirected(t *testing.T) {
	f := newFixture(t)
	r := f.request(routes["role create"].path, routes["role create"].body, true)
	r.Host = "tenant.example"
	r.Header.Set("Origin", "https://tenant.example")
	if code, body, _ := serve(t, f.handler(t), r); code != 421 || body["error"] != "misdirected_request" || len(f.owner.requests) != 0 {
		t.Fatal("platform route answered on another tenant", code, body)
	}
}

func conditionBody(value string) string {
	return `{"statement":{"resource_type":"billing.invoice","action":"invoice.read","conditions":[{"attribute":"a","operator":"equal","value":` + value + `}]}}`
}

func TestStatementValuesMustBeCanonical(t *testing.T) {
	for name, value := range map[string]string{
		"float trailing zero": `{"kind":"float","number":"1.0"}`,
		"negative zero":       `{"kind":"float","number":"-0"}`,
		"float exponent":      `{"kind":"float","number":"1e0"}`,
		"int leading zero":    `{"kind":"int","number":"01"}`,
		"time with an offset": `{"kind":"time","string":"2026-01-01T02:00:00+02:00"}`,
		"time trailing zeros": `{"kind":"time","string":"2026-01-01T00:00:00.500Z"}`,
		"set unsorted":        `{"kind":"string_set","set":["b","a"]}`,
		"set duplicate":       `{"kind":"string_set","set":["a","a"]}`,
		"set missing":         `{"kind":"string_set"}`,
		"string with a set":   `{"kind":"string","string":"x","set":["a"]}`,
		"ip not canonical":    `{"kind":"ip","string":"2001:DB8::1"}`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			if code, body, _ := serve(t, f.handler(t), f.request(routes["statement create"].path, conditionBody(value), true)); code != 400 || len(f.owner.requests) != 0 {
				t.Fatal("non-canonical value admitted", code, body)
			}
		})
	}
	for name, value := range map[string]string{
		"float":     `{"kind":"float","number":"1.5"}`,
		"time":      `{"kind":"time","string":"2026-01-01T00:00:00.5Z"}`,
		"empty set": `{"kind":"string_set","set":[]}`,
		"set":       `{"kind":"string_set","set":["a","b"]}`,
	} {
		t.Run("canonical "+name, func(t *testing.T) {
			f := newFixture(t)
			if code, body, _ := serve(t, f.handler(t), f.request(routes["statement create"].path, conditionBody(value), true)); code != 200 || len(f.owner.requests) != 1 {
				t.Fatal("canonical value refused", code, body)
			}
		})
	}
}

func TestDeleteWithoutAPhaseIsNotAResult(t *testing.T) {
	f := newFixture(t)
	f.owner.deletion = platformhttp.DeletionResult{PolicyVersion: 7}
	if code, body, _ := serve(t, f.handler(t), f.request(routes["role delete"].path, routes["role delete"].body, false)); code != 503 || body["error"] != "unavailable" {
		t.Fatal("phase-less delete answered as a result", code, body)
	}
}

func TestFloatsUseTheJCSNumberForm(t *testing.T) {
	for _, number := range []string{"1.5", "100", "0.000001", "1e-7", "1.5e-7", "1e+21", "123456789012345680000", "-2.5"} {
		f := newFixture(t)
		if code, body, _ := serve(t, f.handler(t), f.request(routes["statement create"].path, conditionBody(`{"kind":"float","number":"`+number+`"}`), true)); code != 200 {
			t.Fatal("JCS number refused", number, code, body)
		}
	}
	for _, number := range []string{"1e2", "1E+21", "1e21", "1.5e-07", "0.0000001", "1000000000000000000000", "1.50", "+1"} {
		f := newFixture(t)
		if code, body, _ := serve(t, f.handler(t), f.request(routes["statement create"].path, conditionBody(`{"kind":"float","number":"`+number+`"}`), true)); code != 400 {
			t.Fatal("non-JCS number admitted", number, code, body)
		}
	}
}
