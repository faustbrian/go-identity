package oauthhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"
)

const providerAccessTokenTestBody = `{"accountID":"account-a","scopes":["email"],"refresh":"stored_only"}`

type providerAccessTokenTestService struct {
	calls int
	call  func(context.Context, ProviderAccessTokenInput) (oauth.AccessTokenResult, error)
}

func (s *providerAccessTokenTestService) AccessProviderToken(ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
	s.calls++
	return s.call(ctx, in)
}

type providerAccessTokenTestReader struct {
	observation session.SessionObservation
	calls       int
	order       *[]string
}

func (r *providerAccessTokenTestReader) ObserveSession(context.Context, session.SessionLookup) (session.SessionObservation, error) {
	r.calls++
	*r.order = append(*r.order, "session")
	return r.observation, nil
}

// Match the existing HTTP synthetic fixtures: the real in-memory primitive
// owns accounting, while this adapter explicitly selects process-local tests.
type providerAccessTokenTestRate struct {
	*memory.Store
	calls int
	order *[]string
	fail  bool
}

func (*providerAccessTokenTestRate) Name() string { return "synthetic-access-token-rate" }

func (r *providerAccessTokenTestRate) AdmitStrict(ctx context.Context, request ratelimit.Request) (ratelimit.Decision, error) {
	r.calls++
	*r.order = append(*r.order, "rate")
	if r.fail {
		return ratelimit.Decision{}, ratelimit.UnknownOutcome(nil)
	}
	p := request.Policy
	request.Policy, _ = ratelimit.NewPolicy(ratelimit.PolicySpec{ID: p.ID(), Revision: p.Revision(), Algorithm: p.Algorithm(), Capacity: p.Capacity(), Period: p.Period(), Consistency: ratelimit.ConsistencyProcessLocal})
	return r.Store.AdmitStrict(ctx, request)
}

type providerAccessTokenTestFixture struct {
	config  ProviderAccessTokenConfig
	clock   *accessTokenResponseClock
	reader  *providerAccessTokenTestReader
	rate    *providerAccessTokenTestRate
	service *providerAccessTokenTestService
	order   []string
}

func providerAccessTokenHandlerFixture(t *testing.T) *providerAccessTokenTestFixture {
	t.Helper()
	f := &providerAccessTokenTestFixture{clock: &accessTokenResponseClock{now: time.Date(2026, 12, 15, 17, 0, 0, 0, time.UTC)}}
	key, err := session.NewDigestKey(1, []byte(strings.Repeat("d", 32)))
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(strings.Repeat("A", 43))
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := token.Digest(key, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := session.NewAuthoritySnapshot(session.AuthoritySnapshotSpec{
		Global:        session.AuthorityBinding{ScopeKey: "global:deployment", Version: 1},
		Tenant:        session.AuthorityBinding{ScopeKey: "tenant:tenant-a", Version: 1},
		User:          session.AuthorityBinding{ScopeKey: "user:tenant-a:user-a", Version: 1},
		Identifier:    session.AuthorityBinding{ScopeKey: "identifier:tenant-a:user-a", Version: 1},
		Credential:    session.AuthorityBinding{ScopeKey: "credential:tenant-a:user-a", Version: 1},
		SessionFamily: session.AuthorityBinding{ScopeKey: "family:tenant-a:family-a", Version: 1},
		Session:       session.AuthorityBinding{ScopeKey: "session:tenant-a:session-a", Version: 1},
		Authorization: session.AuthorityBinding{ScopeKey: "authorization:tenant-a:user-a", Version: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	remember, err := session.ResolveRememberPolicy(session.BrowserSession, session.LifetimeConfig{Default: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: time.Hour, RefreshAfter: 30 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	now := f.clock.now
	spec := session.SessionSpec{SessionID: "session-a", FamilyID: "family-a", TenantID: "tenant-a", UserID: "user-a", Audience: "identity-service", Version: 1, FamilyVersion: 1, Remember: remember, Authority: authority, Lookup: lookup, IssuedAt: now, LastActivityAt: now,
		Authentication: session.AuthenticationMetadata{Kind: session.AuthenticationVerified, Proof: auth.Proof{ID: "abcdefghijklmnopqrstuv", Tenant: "tenant-a", Subject: "user-a", Method: "password", Assurance: auth.AssuranceSingleFactor, Purpose: "session-issue", Audience: "identity-service", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}, ProofVersion: 1, CredentialID: "password-a", CredentialVersion: 1}}
	record, err := session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	f.reader = &providerAccessTokenTestReader{order: &f.order, observation: session.SessionObservation{Session: record, Current: authority, Active: true, ReadStartedAt: now, ValidUntil: now.Add(20 * time.Second)}}
	sessions, err := session.NewSessionService(f.reader, session.ServiceConfig{Profile: session.StorageStatefulOpaque, Audience: "identity-service", Clock: f.clock, MaximumDuration: time.Second, ClockUncertainty: time.Millisecond, LookupKeys: []session.DigestKey{key}})
	if err != nil {
		t.Fatal(err)
	}
	store, err := memory.New(memory.Options{MaxKeys: 128, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	f.rate = &providerAccessTokenTestRate{Store: store, order: &f.order}
	rate, err := identityhttp.NewAuthRateLimiter(identityhttp.AuthRateConfig{Shared: f.rate, Namespace: "access-token-test", IdentifierKey: [32]byte{1}, Now: f.clock.Now, MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rate.Close() })
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_session", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	f.service = &providerAccessTokenTestService{}
	f.service.call = func(ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
		f.order = append(f.order, "service")
		if err := in.ConsumeProviderRate(ctx, "tenant-a", "user-a", "account-a", "configured"); err != nil {
			return oauth.AccessTokenResult{}, err
		}
		return f.result(t), nil
	}
	f.config = ProviderAccessTokenConfig{Network: identityhttp.NetworkConfig{Limits: identityhttp.Limits{MaximumHeaderBytes: 16384, MaximumURLBytes: 8192, MaximumBodyBytes: 16384, MaximumDecodedBytes: 16384, MaximumFields: 80, MaximumDepth: 8}, MaximumForwardedHops: 1, TenantHosts: []identityhttp.TenantHost{{Host: "app.example", TenantID: "tenant-a"}}}, ProviderID: "configured", Service: f.service, Sessions: sessions, Rate: rate, Cookie: cookie, Origin: "https://app.example", PolicyRevision: 1, Now: f.clock.Now, MaximumDuration: time.Second}
	return f
}

func (f *providerAccessTokenTestFixture) result(t *testing.T) oauth.AccessTokenResult {
	t.Helper()
	scopes, _ := oauth.NewScopeSet([]string{"email"})
	result, err := oauth.NewAccessTokenResult([]byte("synthetic-access-value"), f.clock.now.Add(time.Minute), scopes, identity.CommitOutcomeCommitted, f.clock)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func providerAccessTokenHandlerRequest() *http.Request {
	r := httptest.NewRequest("POST", "https://app.example/v1/account/access-token", strings.NewReader(providerAccessTokenTestBody))
	r.RequestURI = r.URL.RequestURI()
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-CSRF-Token", strings.Repeat("A", 43))
	r.Header.Set("Idempotency-Key", "synthetic-access-retry")
	r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: strings.Repeat("A", 43)})
	return r
}

func serveProviderAccessToken(t *testing.T, f *providerAccessTokenTestFixture, request *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	h, err := NewProviderAccessTokenHandler(f.config)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request)
	return w
}

func TestProviderAccessTokenHandlerSharesOneEarlyRateDebitAndValidatedCaller(t *testing.T) {
	f := providerAccessTokenHandlerFixture(t)
	var captured ProviderAccessTokenInput
	var callContext context.Context
	base := f.service.call
	f.service.call = func(ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
		captured, callContext = in, ctx
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("native call lacks a bound")
		}
		if in.Access.Validate() != nil || in.TenantID != "tenant-a" || in.Origin != "https://app.example" || in.Caller.Validate() != nil || in.Caller.Request.Subject.Kind != authorization.SubjectUser || in.Caller.Request.Subject.ID != "user-a" || in.Caller.Request.Action != providerAccessTokenOperation || in.Caller.Request.Resource.ID != "account-a" {
			t.Fatal("transport changed exact input or current session-derived caller")
		}
		return base(ctx, in)
	}
	w := serveProviderAccessToken(t, f, providerAccessTokenHandlerRequest())
	if w.Code != 200 || f.service.calls != 1 || f.reader.calls != 1 || f.rate.calls != 1 || !slices.Equal(f.order, []string{"rate", "session", "service"}) {
		t.Fatalf("expected one provider debit before session and one native call, status=%d", w.Code)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || !strings.Contains(w.Body.String(), `"accessToken":"synthetic-access-value"`) {
		t.Fatal("success did not preserve the access-only response boundary")
	}
	if callContext.Err() == nil || captured.ConsumeProviderRate(callContext, "tenant-a", "user-a", "account-a", "configured") == nil {
		t.Fatal("native rate handoff survived its Handle lifetime")
	}
}

func TestProviderAccessTokenHandlerRejectsInvalidTransportBeforeRateOrSession(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"missing key", func(r *http.Request) { r.Header.Del("Idempotency-Key") }, 400},
		{"duplicate key", func(r *http.Request) { r.Header.Add("Idempotency-Key", "second") }, 400},
		{"missing cookie", func(r *http.Request) { r.Header.Del("Cookie") }, 403},
		{"wrong origin", func(r *http.Request) { r.Header.Set("Origin", "https://other.example") }, 403},
		{"missing csrf", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, 403},
		{"duplicate csrf", func(r *http.Request) { r.Header.Add("X-CSRF-Token", strings.Repeat("A", 43)) }, 400},
		{"query", func(r *http.Request) { r.URL.RawQuery = "mode=stored"; r.RequestURI = r.URL.RequestURI() }, 400},
		{"trailer", func(r *http.Request) { r.Trailer = http.Header{"Extra": {"value"}} }, 400},
		{"wrong method", func(r *http.Request) { r.Method = "GET" }, 400},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := providerAccessTokenHandlerFixture(t)
			r := providerAccessTokenHandlerRequest()
			test.change(r)
			w := serveProviderAccessToken(t, f, r)
			if w.Code != test.status || f.rate.calls != 0 || f.reader.calls != 0 || f.service.calls != 0 || w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), "accessToken") {
				t.Fatalf("invalid transport reached a protected owner or exposed a token, status=%d", w.Code)
			}
		})
	}
}

func TestProviderAccessTokenRateHandoffRejectsAbsentWrongAndRepeatedScope(t *testing.T) {
	for _, choice := range []string{"absent", "tenant", "user", "account", "provider", "unrelated context", "duplicate", "not consumed"} {
		t.Run(choice, func(t *testing.T) {
			f := providerAccessTokenHandlerFixture(t)
			var owned oauth.AccessTokenResult
			f.service.call = func(ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
				tenant, user, account, provider := identity.TenantID("tenant-a"), identity.UserID("user-a"), identity.AccountID("account-a"), "configured"
				switch choice {
				case "absent":
					in = ProviderAccessTokenInput{}
				case "tenant":
					tenant = "tenant-b"
				case "user":
					user = "user-b"
				case "account":
					account = "account-b"
				case "provider":
					provider = "other"
				case "unrelated context":
					ctx = context.Background()
				case "duplicate":
					if err := in.ConsumeProviderRate(ctx, tenant, user, account, provider); err != nil {
						t.Fatal(err)
					}
				}
				if choice != "not consumed" && in.ConsumeProviderRate(ctx, tenant, user, account, provider) == nil {
					t.Fatal("invalid or repeated admission consumed")
				}
				owned = f.result(t)
				if choice == "duplicate" {
					return owned, identity.ForbiddenError{}
				}
				return owned, nil
			}
			w := serveProviderAccessToken(t, f, providerAccessTokenHandlerRequest())
			if w.Code < 400 || strings.Contains(w.Body.String(), "accessToken") || f.rate.calls != 1 {
				t.Fatal("failed admission emitted a token or debited again")
			}
			assertAccessTokenResponseDestroyed(t, owned)
		})
	}
}

func TestProviderAccessTokenRateHandoffSeparatesTwoLiveRequests(t *testing.T) {
	f := providerAccessTokenHandlerFixture(t)
	var first ProviderAccessTokenInput
	var handler http.Handler
	f.service.call = func(ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
		if f.service.calls == 1 {
			first = in
			inner := httptest.NewRecorder()
			handler.ServeHTTP(inner, providerAccessTokenHandlerRequest())
			if inner.Code != 200 {
				t.Fatal("independent nested request failed")
			}
		} else if first.ConsumeProviderRate(ctx, "tenant-a", "user-a", "account-a", "configured") == nil {
			t.Fatal("first request admission was accepted in the second request context")
		}
		if err := in.ConsumeProviderRate(ctx, "tenant-a", "user-a", "account-a", "configured"); err != nil {
			t.Fatal(err)
		}
		return f.result(t), nil
	}
	var err error
	handler, err = NewProviderAccessTokenHandler(f.config)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, providerAccessTokenHandlerRequest())
	if w.Code != 200 || f.service.calls != 2 || f.rate.calls != 2 || f.reader.calls != 2 {
		t.Fatal("separate live requests shared or repeated admission")
	}
}

func TestProviderAccessTokenRateHandoffHasOneConcurrentConsumer(t *testing.T) {
	f := providerAccessTokenHandlerFixture(t)
	f.service.call = func(ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
		var group sync.WaitGroup
		results := make(chan error, 2)
		for range 2 {
			group.Go(func() { results <- in.ConsumeProviderRate(ctx, "tenant-a", "user-a", "account-a", "configured") })
		}
		group.Wait()
		close(results)
		allowed := 0
		for err := range results {
			if err == nil {
				allowed++
			}
		}
		if allowed != 1 {
			t.Fatal("rate handoff did not have exactly one consumer")
		}
		return f.result(t), nil
	}
	if w := serveProviderAccessToken(t, f, providerAccessTokenHandlerRequest()); w.Code != 200 || f.rate.calls != 1 {
		t.Fatal("concurrent consumption changed shared accounting")
	}
}

func TestProviderAccessTokenHandlerSuppressesSuccessAfterExpiryCancellationAndOwnerError(t *testing.T) {
	for _, choice := range []string{"session expired", "freshness expired", "cancelled", "owner error"} {
		t.Run(choice, func(t *testing.T) {
			f := providerAccessTokenHandlerFixture(t)
			if choice == "freshness expired" {
				spec, err := f.reader.observation.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				spec.Authentication.Proof.IssuedAt = f.clock.now.Add(-15*time.Minute + time.Second)
				f.reader.observation.Session, err = session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var owned oauth.AccessTokenResult
			f.service.call = func(ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
				if err := in.ConsumeProviderRate(ctx, "tenant-a", "user-a", "account-a", "configured"); err != nil {
					t.Fatal(err)
				}
				owned = f.result(t)
				switch choice {
				case "session expired":
					f.clock.now = f.clock.now.Add(20 * time.Second)
				case "freshness expired":
					f.clock.now = f.clock.now.Add(time.Second)
				case "cancelled":
					cancel()
				case "owner error":
					return owned, errors.New("synthetic owner failure")
				}
				return owned, nil
			}
			w := serveProviderAccessToken(t, f, providerAccessTokenHandlerRequest().WithContext(ctx))
			if w.Code != 503 || strings.Contains(w.Body.String(), "accessToken") || strings.Contains(w.Body.String(), "synthetic owner failure") {
				t.Fatal("unusable native completion exposed a token or diagnostics")
			}
			assertAccessTokenResponseDestroyed(t, owned)
		})
	}
}

func TestProviderAccessTokenHandlerRetainsTypedOriginalCommandOutcomes(t *testing.T) {
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
		retry  bool
	}{
		{"conflict", identity.ConflictError{CommandID: id}, 409, "conflict", false},
		{"pending", identity.InProgressError{CommandID: id, RetryAfter: 1500 * time.Millisecond}, http.StatusAccepted, "in_progress", true},
		{"unknown", identity.UnknownCommitError{CommandID: id}, http.StatusAccepted, "unknown", false},
		{"unknown beside an outage", errors.Join(identity.UnavailableError{}, identity.UnknownCommitError{CommandID: id}), http.StatusAccepted, "unknown", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := providerAccessTokenHandlerFixture(t)
			f.service.call = func(context.Context, ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
				return oauth.AccessTokenResult{}, test.err
			}
			w := serveProviderAccessToken(t, f, providerAccessTokenHandlerRequest())
			var body refreshErrorResponse
			if json.Unmarshal(w.Body.Bytes(), &body) != nil || w.Code != test.status || body.Error != test.code || body.CommandID != id || strings.Contains(w.Body.String(), "accessToken") {
				t.Fatal("typed original outcome was collapsed or changed")
			}
			if test.retry && w.Header().Get("Retry-After") != "2" {
				t.Fatal("pending retry delay was not bounded ceiling seconds")
			}
		})
	}
}

func TestProviderAccessTokenHandlerRateDenialAndOutagePrecedeSession(t *testing.T) {
	for _, outage := range []bool{false, true} {
		f := providerAccessTokenHandlerFixture(t)
		f.rate.fail = outage
		if !outage {
			network, err := identityhttp.NewNetworkResolver(f.config.Network)
			if err != nil {
				t.Fatal(err)
			}
			facts, err := network.Resolve(providerAccessTokenHandlerRequest())
			if err != nil {
				t.Fatal(err)
			}
			for range 30 {
				if _, err := f.config.Rate.AdmitProviderIP(t.Context(), facts, providerAccessTokenOperation, "configured"); err != nil {
					t.Fatal(err)
				}
			}
		}
		w := serveProviderAccessToken(t, f, providerAccessTokenHandlerRequest())
		want := 429
		if outage {
			want = 503
		}
		if w.Code != want || f.reader.calls != 0 || f.service.calls != 0 || strings.Contains(w.Body.String(), "accessToken") {
			t.Fatal("rate failure reached session or returned a token")
		}
		if !outage && w.Header().Get("Retry-After") == "" {
			t.Fatal("known rate exhaustion lost its retry delay")
		}
	}
}

func TestProviderAccessTokenHandlerRequiresCurrentFreshSessionBeforeNativeCall(t *testing.T) {
	for _, choice := range []string{"inactive", "not fresh"} {
		t.Run(choice, func(t *testing.T) {
			f := providerAccessTokenHandlerFixture(t)
			if choice == "inactive" {
				f.reader.observation.Active = false
			} else {
				spec, err := f.reader.observation.Session.Bindings()
				if err != nil {
					t.Fatal(err)
				}
				spec.Authentication.Proof.IssuedAt = f.clock.now.Add(-15 * time.Minute)
				f.reader.observation.Session, err = session.NewSession(spec)
				if err != nil {
					t.Fatal(err)
				}
			}
			w := serveProviderAccessToken(t, f, providerAccessTokenHandlerRequest())
			if w.Code != 403 || f.service.calls != 0 || f.reader.calls != 1 || f.rate.calls != 1 || strings.Contains(w.Body.String(), "accessToken") {
				t.Fatal("inactive or stale session reached native access disclosure")
			}
		})
	}
}

func TestProviderAccessTokenHandlerDoesNotAppendAnErrorAfterResponseStarted(t *testing.T) {
	for _, short := range []bool{false, true} {
		f := providerAccessTokenHandlerFixture(t)
		var owned oauth.AccessTokenResult
		f.service.call = func(ctx context.Context, in ProviderAccessTokenInput) (oauth.AccessTokenResult, error) {
			if err := in.ConsumeProviderRate(ctx, "tenant-a", "user-a", "account-a", "configured"); err != nil {
				t.Fatal(err)
			}
			owned = f.result(t)
			return owned, nil
		}
		handler, err := NewProviderAccessTokenHandler(f.config)
		if err != nil {
			t.Fatal(err)
		}
		response := &accessTokenFailingWriter{header: make(http.Header), short: short}
		handler.ServeHTTP(response, providerAccessTokenHandlerRequest())
		if response.status != 200 || response.writes != 1 {
			t.Fatal("writer failure or short write caused a second response")
		}
		assertAccessTokenResponseDestroyed(t, owned)
	}
}
