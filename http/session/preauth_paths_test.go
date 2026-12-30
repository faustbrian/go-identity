package sessionhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	ratelimit "github.com/faustbrian/go-rate-limit/v2"
	"github.com/faustbrian/go-rate-limit/v2/memory"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// preAuthHostRequest is preAuthHTTPRequest sent to another host and origin.
func preAuthHostRequest(host, body string) *http.Request {
	r := preAuthHTTPRequest(body)
	r.Host = host
	r.Header.Set("Origin", "https://"+host)
	return r
}

// preAuthErrorBody is the exact body, newline included, of a pre-auth
// refusal before any command was prepared.
func preAuthErrorBody(t *testing.T, code string) string {
	t.Helper()
	body, err := json.Marshal(sessionhttp.PreAuthResponse{CommitOutcome: "none", Error: code})
	if err != nil {
		t.Fatal(err)
	}
	return string(body) + "\n"
}

func TestPreAuthStateAttemptBeforeHandleIsNone(t *testing.T) {
	out, attempted := sessionhttp.PreAuthState{}.Attempt()
	if attempted ||
		!reflect.DeepEqual(out, sessionhttp.PreAuthResponse{CommitOutcome: "none"}) {
		t.Fatalf("zero state reported an attempt: %+v %v", out, attempted)
	}
}

func TestPreAuthHandlerRefusesInvalidDeviceAndNetworkConfiguration(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	if h, err := sessionhttp.NewPreAuthHandlerWithBrowserDeviceAndMiddleware(
		c,
		session.BrowserDeviceConfig{},
		nil,
	); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid browser-device configuration was admitted", err)
	}
	c.Network = identityhttp.NetworkConfig{}
	_, want := identityhttp.NewNetworkResolver(c.Network)
	if want == nil {
		t.Fatal("the empty network configuration resolves")
	}
	if h, err := sessionhttp.NewPreAuthHandler(c); h != nil || err == nil || err.Error() != want.Error() {
		t.Fatal("the network resolver's refusal was not returned", err)
	}
	if owner.prepares.Load() != 0 || executor.calls.Load() != 0 {
		t.Fatal("a refused composition performed IO")
	}
}

func TestPreAuthHTTPRoutesOnlyItsPathAndMethod(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, method, path, code, allow string
		status                          int
	}{
		{
			"foreign path",
			http.MethodPost,
			"/v1/session/preauth-other",
			"not_found",
			"",
			404,
		},
		{
			"wrong method",
			http.MethodGet,
			"/v1/session/preauth-issue",
			"method_not_allowed",
			http.MethodPost,
			405,
		},
	} {
		r := preAuthHTTPRequest(`{}`)
		r.Method, r.URL.Path = test.method, test.path
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != test.status ||
			w.Body.String() != preAuthErrorBody(t, test.code) ||
			w.Header().Get("Allow") != test.allow ||
			len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf(
				"%s: status=%d allow=%q body=%s",
				test.name,
				w.Code,
				w.Header().Get("Allow"),
				w.Body,
			)
		}
	}
	if owner.prepares.Load() != 0 || executor.calls.Load() != 0 {
		t.Fatal("a misrouted request reached the owner")
	}
}

func TestPreAuthHTTPRefusesANonTenantRealm(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	c.Network.PublicHosts = []string{"public.example"}
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHostRequest("public.example", `{}`))
	if w.Code != http.StatusMisdirectedRequest ||
		w.Body.String() != preAuthErrorBody(t, "misdirected_request") ||
		owner.prepares.Load() != 0 ||
		executor.calls.Load() != 0 {
		t.Fatalf("a public-realm request was admitted: status=%d body=%s", w.Code, w.Body)
	}
}

// targetTenantHost adds a transfer-target method on another origin of the
// same tenant, so a request from that origin selects the target guard.
func targetTenantHost(t *testing.T, c *sessionhttp.PreAuthConfig) {
	t.Helper()
	c.Network.TenantHosts = append(
		c.Network.TenantHosts,
		identityhttp.TenantHost{Host: "target.example", TenantID: "tenant-a"},
	)
	method, _, _ := transferTargetPreAuthHTTPMethod(t, *c)
	method.Origin = "https://target.example"
	c.Methods = append(c.Methods, method)
}

func TestPreAuthHTTPRecoveryAndAccountSetRefuseTheTargetOrigin(t *testing.T) {
	t.Run(
		"sso recovery",
		func(t *testing.T) {
			c, owner, body := ssoRecoveryPreAuthFixture(t)
			targetTenantHost(t, &c)
			h, err := sessionhttp.NewPreAuthHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHostRequest("target.example", body))
			if w.Code != http.StatusForbidden ||
				w.Body.String() != preAuthErrorBody(t, "origin_denied") ||
				owner.calls != 0 {
				t.Fatalf(
					"recovery admitted the transfer target origin: status=%d body=%s",
					w.Code,
					w.Body,
				)
			}
		},
	)
	t.Run(
		"account set password",
		func(t *testing.T) {
			c, owner, executor := preAuthAccountSetConfig(t)
			targetTenantHost(t, &c)
			feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(
				c,
				nil,
				accountSetBootstrapKey(t),
				accountSetBrowserScope().Audience,
				nil,
			)
			if err != nil {
				t.Fatal(err)
			}
			h, _, err := identityhttp.NewDocumentedHandler(
				t.Context(),
				identityhttp.DocumentConfig{Title: "Identity", Version: "1"},
				identityhttp.FeatureServices{
					Features: []identityhttp.Feature{feature},
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(
				w,
				preAuthHostRequest("target.example", `{"method":"password"}`),
			)
			if w.Code != http.StatusForbidden ||
				w.Body.String() != preAuthErrorBody(t, "origin_denied") ||
				owner.prepares.Load() != 0 ||
				executor.calls.Load() != 0 ||
				len(w.Header().Values("Set-Cookie")) != 0 {
				t.Fatalf(
					"account-set custody opened on the target origin: status=%d body=%s",
					w.Code,
					w.Body,
				)
			}
		},
	)
}

// failingShared refuses every admission with a dependency error, not a
// rate-limit decision.
type failingShared struct {
	*memory.Store
}

func (*failingShared) Name() string {
	return "failing-shared"
}

func (*failingShared) AdmitStrict(context.Context, ratelimit.Request) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, errors.New("private rate store diagnostic")
}

func TestPreAuthHTTPRateDependencyFailureIsUnavailable(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	store, err := memory.New(memory.Options{MaxKeys: 16, Shards: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(
		func() {
			store.Close()
		},
	)
	rate, err := identityhttp.NewAuthRateLimiter(
		identityhttp.AuthRateConfig{
			Shared:          &failingShared{store},
			Namespace:       "preauth-failing",
			Now:             c.Now,
			IdentifierKey:   [32]byte{1},
			MaximumDuration: time.Second,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(
		func() {
			rate.Close()
		},
	)
	c.Rate = rate
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(`{}`))
	if w.Code != http.StatusServiceUnavailable ||
		w.Body.String() != preAuthErrorBody(t, "unavailable") ||
		strings.Contains(w.Body.String(), "diagnostic") ||
		owner.prepares.Load() != 0 ||
		executor.calls.Load() != 0 {
		t.Fatalf(
			"a failing rate store admitted or leaked: status=%d body=%s",
			w.Code,
			w.Body,
		)
	}
}

// failingPrepareOwner refuses preparation; valuePreAuthOwner is a value,
// not a pointer, so the typed-nil guard must accept it.
type failingPrepareOwner struct {
	*preAuthOwner
}

func (o failingPrepareOwner) Prepare(
	context.Context,
	session.PreAuthPrepareInput,
) (session.PreparedPreAuthIssuance, error) {
	o.prepares.Add(1)
	return session.PreparedPreAuthIssuance{}, errors.New("private owner diagnostic")
}

type valuePreAuthOwner struct {
	owner *preAuthOwner
}

func (v valuePreAuthOwner) Prepare(
	ctx context.Context,
	i session.PreAuthPrepareInput,
) (session.PreparedPreAuthIssuance, error) {
	return v.owner.Prepare(ctx, i)
}

func (v valuePreAuthOwner) Issue(
	ctx context.Context,
	p session.PreparedPreAuthIssuance,
) (session.PreAuthIssueResult, error) {
	return v.owner.Issue(ctx, p)
}

func TestPreAuthHTTPOwnerPreparationFailureIsUnavailable(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	c.Service = failingPrepareOwner{owner}
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(`{}`))
	var out sessionhttp.PreAuthResponse
	if w.Code != http.StatusServiceUnavailable ||
		json.Unmarshal(w.Body.Bytes(), &out) != nil ||
		out.Error != "unavailable" ||
		out.CommitOutcome != "none" ||
		out.Issued ||
		out.CommandID == "" ||
		out.FlowID != "" ||
		owner.prepares.Load() != 1 ||
		executor.calls.Load() != 0 ||
		len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("a failed preparation answered: status=%d body=%s", w.Code, w.Body)
	}
}

func TestPreAuthHTTPValueOwnerIsAccepted(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	c.Service = valuePreAuthOwner{owner}
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal("a value owner was taken for a typed nil", err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(`{}`))
	var out sessionhttp.PreAuthResponse
	if w.Code != 200 ||
		json.Unmarshal(w.Body.Bytes(), &out) != nil ||
		!out.Issued ||
		out.CommitOutcome != "committed" ||
		owner.prepares.Load() != 1 ||
		executor.calls.Load() != 1 {
		t.Fatalf("a value owner did not issue: status=%d body=%s", w.Code, w.Body)
	}
	if cookies := w.Result().Cookies(); len(cookies) != 1 ||
		cookies[0].Name != "__Host-identity_flow" ||
		cookies[0].MaxAge != 300 {
		t.Fatalf("a value owner's flow cookie is missing: %v", cookies)
	}
}

func TestPreAuthHTTPConflictAndInProgressAreRetryableWithoutCookie(t *testing.T) {
	for _, test := range []struct {
		outcome    identity.CommitOutcome
		code, want string
		retry      time.Duration
		header     string
	}{
		{identity.CommitOutcomeConflict, "conflict", "conflict", 0, ""},
		{
			identity.CommitOutcomeInProgress,
			"in_progress",
			"in_progress",
			1500 * time.Millisecond,
			"2",
		},
	} {
		c, owner, executor := preAuthHTTPFixture(t)
		owner.mutate = func(out session.PreAuthIssueResult) session.PreAuthIssueResult {
			out.CommitOutcome, out.RetryAfter = test.outcome, test.retry
			return out
		}
		h, err := sessionhttp.NewPreAuthHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, preAuthHTTPRequest(`{}`))
		var out sessionhttp.PreAuthResponse
		if w.Code != http.StatusConflict ||
			json.Unmarshal(w.Body.Bytes(), &out) != nil ||
			out.Error != test.code ||
			out.CommitOutcome != test.want ||
			out.Issued ||
			out.CommandID != executor.last.CommandID ||
			out.FlowID == "" ||
			w.Header().Get("Retry-After") != test.header ||
			len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf(
				"%s: status=%d retry=%q body=%s",
				test.code,
				w.Code,
				w.Header().Get("Retry-After"),
				w.Body,
			)
		}
	}
}

// A result bound to the original command but without a defined outcome may
// still describe a commit: it answers unknown with that command, never none.
func TestPreAuthHTTPBoundResultWithoutOutcomeIsUnknown(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	owner.mutate = func(out session.PreAuthIssueResult) session.PreAuthIssueResult {
		out.CommitOutcome = identity.CommitOutcomeInvalid
		return out
	}
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(`{}`))
	var out sessionhttp.PreAuthResponse
	if w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "unavailable" ||
		out.CommitOutcome != "unknown" || out.Issued || out.CommandID == "" || out.CommandID != executor.last.CommandID || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
}

func TestPreAuthHandlerRefusesInvalidLimitsTargetOriginAndMiddleware(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	limits := c
	limits.Network.Limits.MaximumDepth = 0
	_, wantLimits := identityhttp.NewRequestDecoder(limits.Network.Limits)
	if wantLimits == nil {
		t.Fatal("zero depth limits are accepted")
	}
	if h, err := sessionhttp.NewPreAuthHandler(limits); h != nil || err == nil || err.Error() != wantLimits.Error() {
		t.Fatal("the request decoder's refusal was not returned", err)
	}
	unlisted := c
	method, _, _ := transferTargetPreAuthHTTPMethod(t, unlisted)
	method.Origin = "https://TARGET.example"
	unlisted.Methods = []sessionhttp.PreAuthMethod{method}
	if h, err := sessionhttp.NewPreAuthHandler(unlisted); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("a non-canonical transfer target origin was admitted", err)
	}
	broken := []identityhttp.MiddlewareDescriptor{{}}
	if h, err := sessionhttp.NewPreAuthHandlerWithMiddleware(c, broken); h != nil || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an unattributed middleware was admitted", err)
	}
	if owner.prepares.Load() != 0 || executor.calls.Load() != 0 {
		t.Fatal("a refused composition performed IO")
	}
}

func TestPreAuthHTTPUnrevealableTokenIsUnavailableWithoutCookie(t *testing.T) {
	for name, spoil := range map[string]func(
		session.PreAuthIssueResult,
	) session.PreAuthIssueResult{
		"zero token": func(
			out session.PreAuthIssueResult,
		) session.PreAuthIssueResult {
			out.Token = session.Token{}
			return out
		},
		"already revealed": func(
			out session.PreAuthIssueResult,
		) session.PreAuthIssueResult {
			_, _ = out.Token.Reveal()
			return out
		},
	} {
		c, owner, executor := preAuthHTTPFixture(t)
		owner.mutate = spoil
		h, err := sessionhttp.NewPreAuthHandler(c)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, preAuthHTTPRequest(`{}`))
		var out sessionhttp.PreAuthResponse
		if w.Code != http.StatusServiceUnavailable ||
			json.Unmarshal(w.Body.Bytes(), &out) != nil ||
			out.Error != "unavailable" ||
			out.CommitOutcome != "committed" ||
			out.Issued ||
			out.CommandID != executor.last.CommandID ||
			len(w.Result().Cookies()) != 0 {
			t.Fatalf("%s: status=%d body=%s", name, w.Code, w.Body)
		}
	}
}

// The device is resolved while decoding and checked again before issuing:
// custody that expires in between is refused, not renewed. The clock moves
// in a MiddlewareBeforeHandler hook, which the pipeline runs after Decode and
// Admit (http/pipeline.go), so Decode resolved the device while it was live.
func TestPreAuthBrowserDeviceExpiringBeforeHandleIsRefused(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	start := c.Now()
	current := start
	c.Now = func() time.Time {
		return current
	}
	d := browserDeviceHTTPConfig(t)
	expire := false
	advance := func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if expire {
					current = start.Add(d.Lifetime)
				}
				next.ServeHTTP(w, r)
			},
		)
	}
	h, err := sessionhttp.NewPreAuthHandlerWithBrowserDeviceAndMiddleware(
		c,
		d,
		[]identityhttp.MiddlewareDescriptor{
			{
				Owner: "identity/session",
				Middleware: identityhttp.Middleware{
					Name:    "clock",
					Phase:   identityhttp.MiddlewareBeforeHandler,
					Order:   1,
					Handler: advance,
				},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(`{}`))
	var device *http.Cookie
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "__Host-identity_device" {
			device = cookie
		}
	}
	if w.Code != 200 || device == nil {
		t.Fatal("no device custody was issued", w.Code)
	}
	expire = true
	r := preAuthHTTPRequest(`{}`)
	r.AddCookie(device)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 ||
		w.Body.String() != preAuthErrorBody(t, "invalid_request") ||
		len(w.Result().Cookies()) != 0 ||
		owner.prepares.Load() != 1 ||
		executor.calls.Load() != 1 {
		t.Fatalf(
			"expired device custody reached issuance: status=%d body=%s",
			w.Code,
			w.Body,
		)
	}
}

// A device cookie expires a day after issue, so a clock in the last day of
// year 9999 cannot mint one: issuing fails closed before any preparation.
func TestPreAuthBrowserDeviceThatCannotBeMintedIsUnavailable(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	c.Now = func() time.Time {
		return time.Date(9999, 12, 31, 12, 0, 0, 0, time.UTC)
	}
	h, err := sessionhttp.NewPreAuthHandlerWithBrowserDevice(c, browserDeviceHTTPConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(`{}`))
	if w.Code != http.StatusServiceUnavailable ||
		w.Body.String() != preAuthErrorBody(t, "unavailable") ||
		len(w.Result().Cookies()) != 0 ||
		owner.prepares.Load() != 0 ||
		executor.calls.Load() != 0 {
		t.Fatalf("an unmintable device reached issuance: status=%d body=%s", w.Code, w.Body)
	}
}

func TestPreAuthFeaturesRefuseInvalidDeviceAndProfiles(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	if feature, err := sessionhttp.NewPreAuthFeatureWithBrowserDevice(
		c,
		session.BrowserDeviceConfig{},
	); feature.ID() != "" || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid device configuration exposed a feature", err)
	}
	if feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(
		c,
		&session.BrowserDeviceConfig{},
		accountSetBootstrapKey(t),
		accountSetBrowserScope().Audience,
		nil,
	); feature.ID() != "" || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid account-set device configuration exposed a feature", err)
	}
	f := newLogout(t, session.CredentialCookie)
	if feature, err := sessionhttp.NewFeatureWithPreAuth(sessionhttp.SignOutConfig{}, c); feature.ID() != "" || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid session profile exposed a combined feature", err)
	}
	invalid := c
	invalid.Service = nil
	if feature, err := sessionhttp.NewFeatureWithPreAuth(f.config, invalid); feature.ID() != "" || !errors.Is(err, identityhttp.ErrInvalidInput) {
		t.Fatal("an invalid pre-auth profile exposed a combined feature", err)
	}
	if owner.prepares.Load() != 0 || executor.calls.Load() != 0 {
		t.Fatal("a refused feature performed IO")
	}
}

// A request cancelled at the account-set cookie step, after issuance
// committed, is answered unavailable and delivers neither cookie.
func TestPreAuthAccountSetCancelledAtTheCookieStepDeliversNothing(t *testing.T) {
	c, owner, executor := preAuthAccountSetConfig(t)
	feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(c, nil, accountSetBootstrapKey(t), accountSetBrowserScope().Audience, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	steps := 0
	t.Cleanup(sessionhttp.SetPreAuthAccountSetCookieStep(func() {
		steps++
		cancel()
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(`{"method":"password"}`).WithContext(ctx))
	var out sessionhttp.PreAuthResponse
	if steps != 1 || w.Code != http.StatusServiceUnavailable || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Error != "unavailable" || out.Issued || out.CommitOutcome != "committed" || owner.prepares.Load() != 1 || executor.calls.Load() != 1 || len(w.Result().Cookies()) != 0 {
		t.Fatalf("steps=%d status=%d body=%s", steps, w.Code, w.Body)
	}
}

// The account-set password flow is bound to the configured origin itself:
// a request to another host of the same tenant is refused even when its
// Origin header names the configured origin.
func TestPreAuthAccountSetRefusesAnotherHostOfTheTenant(t *testing.T) {
	c, owner, executor := preAuthAccountSetConfig(t)
	c.Network.TenantHosts = append(c.Network.TenantHosts, identityhttp.TenantHost{Host: "second.example", TenantID: "tenant-a"})
	feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(c, nil, accountSetBootstrapKey(t), accountSetBrowserScope().Audience, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	r := preAuthHTTPRequest(`{"method":"password"}`)
	r.Host = "second.example"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || w.Body.String() != preAuthErrorBody(t, "origin_denied") || len(w.Result().Cookies()) != 0 || owner.prepares.Load() != 0 || executor.calls.Load() != 0 {
		t.Fatalf("account-set custody opened on another host: status=%d body=%s", w.Code, w.Body)
	}
}
