//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

type passwordTOTPLastLoginContextKey struct{}

type passwordTOTPLastLoginSnapshot struct {
	exists                    bool
	method, observed, expires string
}

type passwordTOTPLastLoginFixture struct {
	selected bool
	http     *passwordTOTPHTTPPreferencesFixture
	policy   session.LastLoginMethodPolicy
	schema   string
	cookie   string
	user     identity.UserID
	expected passwordTOTPLastLoginSnapshot
	ready    bool

	challenged, denied, rolledBack, completed, replayed bool
}

func TestReferencePostgresPasswordTOTPDurableLastMethodHTTPS(t *testing.T) {
	// Reuse the repository's existing private Reference cluster preflight;
	// this only verifies ownership and selects no OAuth behavior.
	requireReferenceAuthorizationPreloginCluster(t)
	for _, selected := range []bool{false, true} {
		name := "default"
		if selected {
			name = "selected"
		}
		t.Run(name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
				passwordTOTPLastLogin: &passwordTOTPLastLoginFixture{selected: selected},
			}, true)
		})
	}
}

func (p *passwordTOTPLastLoginFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	var err error
	p.policy, err = session.NewLastLoginMethodPolicy(session.LastLoginMethodPolicyConfig{
		Namespace: "reference.password-totp-method", NoticeVersion: "explicit-v1",
		Methods: []session.LoginMethodID{"password", "totp"}, Retention: 72 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Session.LastLoginMethodHistory = true
	if p.selected {
		c.Session.LastLoginMethod = &p.policy
	}
	if p.http != nil {
		// Keep the held request-key window short but never below one full
		// execution, so the recovery oracle cannot take over a live attempt.
		coordinator := &c.Session.Native.Execution.Coordinator
		coordinator.LeaseDuration = min(coordinator.LeaseDuration, max(3*time.Second, coordinator.MaximumDuration+time.Second))
		p.http.lease = coordinator.LeaseDuration
	}
	p.schema = pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize()
	attrs, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	p.cookie = attrs.Name
}

func (p *passwordTOTPLastLoginFixture) snapshot(t *testing.T, ctx context.Context, f liveStores) passwordTOTPLastLoginSnapshot {
	t.Helper()
	scope, err := p.policy.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	var out passwordTOTPLastLoginSnapshot
	err = f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(method,''),COALESCE(observed_at,''),COALESCE(expires_at,'')
 FROM `+p.schema+`.last_login_methods WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3 AND notice_version=$4`,
		string(otpTenant), string(p.user), scope.Namespace, scope.NoticeVersion).Scan(&out.method, &out.observed, &out.expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return out
	}
	if err != nil {
		t.Fatal("original durable observation unavailable", err)
	}
	out.exists = true
	return out
}

func (p *passwordTOTPLastLoginFixture) source(t *testing.T, cookies []*http.Cookie) session.GetRequest {
	t.Helper()
	var wire string
	for _, cookie := range cookies {
		if cookie.Name == p.cookie {
			if wire != "" {
				t.Fatal("duplicate original session cookie")
			}
			wire = cookie.Value
		}
	}
	token, err := session.ParseToken(wire)
	if err != nil {
		t.Fatal("original session cookie missing")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	return session.GetRequest{TenantID: otpTenant, Credential: credential}
}

func (p *passwordTOTPLastLoginFixture) authenticated(t *testing.T, ctx context.Context, features reference.FeatureSet, cookies []*http.Cookie) session.Session {
	t.Helper()
	primary, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	current, err := primary.Get(ctx, p.source(t, cookies))
	spec, bindErr := current.Session.Bindings()
	if err != nil || bindErr != nil || !current.Authenticated || spec.UserID != p.user {
		t.Fatal("real password browser has no current original authority", err)
	}
	return current.Session
}

func (p *passwordTOTPLastLoginFixture) beforeEnrollment(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	p.user = user
	p.authenticated(t, ctx, features, cookies)
	if p.http != nil {
		p.http.client, p.http.base, p.http.origin = client, base, origin
		p.http.initialProof = wireCSRF
	}
	service, err := features.SessionLastLoginMethods()
	if p.selected {
		if err != nil {
			t.Fatal("selected durable preference owner unavailable", err)
		}
		if p.http != nil {
			p.http.initialConsent(t, ctx, cookies, wireCSRF)
		} else {
			csrf, err := session.ParseCSRFToken(wireCSRF)
			if err != nil {
				t.Fatal(err)
			}
			command, _ := identity.NewCommandID()
			out, err := service.Change(ctx, reference.SessionLastLoginMethodPreferenceRequest{
				Source: p.source(t, cookies), Proof: csrf, Kind: session.LastLoginMethodOptIn,
				CommandID: command, CorrelationID: string(command),
			})
			if err != nil || out.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("real browser could not commit original explicit consent", err)
			}
		}
	} else if err == nil || service != nil {
		t.Fatal("retained optional history implicitly activated tracking")
	}
	before := p.snapshot(t, ctx, f)
	if before.exists != p.selected || before.method != "" {
		t.Fatal("consent itself recorded the earlier unconsented authentication")
	}
	// The exact ordinary HTTP owners create this pre-enrollment fallback. No
	// user/session/factor or advisory observation is seeded by the fixture.
	post := func(path string, body any, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader(string(wire)))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal("genuine fallback HTTP request failed", err)
		}
		payload, err := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if err != nil || closeErr != nil || len(payload) > 16384 || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("genuine fallback HTTP request did not complete", path, response.StatusCode)
		}
		return response, payload
	}
	issued, payload := post("/v1/session/preauth-issue", map[string]any{"method": "password"}, nil)
	var flow sessionhttp.PreAuthResponse
	if json.Unmarshal(payload, &flow) != nil || !flow.Issued {
		t.Fatal("ordinary pre-enrollment password flow not issued")
	}
	response, payload := post("/v1/password/signin", map[string]any{
		"flowID": flow.FlowID, "identifier": "registered@example.invalid",
		"password": "synthetic-registration-password", "callbackURL": origin + "/reset",
	}, issued.Cookies())
	var signed passwordhttp.SigninResponse
	if json.Unmarshal(payload, &signed) != nil || !signed.SignedIn || signed.CommitOutcome != "committed" {
		t.Fatal("known-empty MFA fallback did not genuinely authenticate")
	}
	current := p.authenticated(t, ctx, features, response.Cookies())
	spec, _ := current.Bindings()
	p.expected = p.snapshot(t, ctx, f)
	if p.selected {
		p.requireObservation(t, p.expected, "password", spec.Authentication.Proof.IssuedAt)
	} else if p.expected.exists {
		t.Fatal("default fallback created durable observation state")
	}
	p.ready = true
}

func (p *passwordTOTPLastLoginFixture) requireObservation(t *testing.T, got passwordTOTPLastLoginSnapshot, method string, at time.Time) {
	t.Helper()
	observed, e1 := time.Parse(time.RFC3339Nano, got.observed)
	expires, e2 := time.Parse(time.RFC3339Nano, got.expires)
	scope, err := p.policy.Bindings()
	if !got.exists || got.method != method || e1 != nil || e2 != nil || err != nil || !observed.Equal(at) || !expires.Equal(at.Add(scope.Retention)) {
		t.Fatal("durable method/time/retention did not match actual successful native authentication")
	}
}

func (p *passwordTOTPLastLoginFixture) observeResponse(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, path string, response *http.Response, payload []byte) {
	if p == nil {
		return
	}
	t.Helper()
	if !p.ready {
		t.Fatal("selected journey omitted original consent/fallback preparation")
	}
	var result struct {
		SignedIn                        bool
		Error, CommitOutcome, SessionID string
	}
	if json.Unmarshal(payload, &result) != nil {
		t.Fatal("original MFA response not readable")
	}
	if path == "/v1/mfa/totp-verify" {
		if response.StatusCode == http.StatusOK && result.SignedIn {
			if p.completed {
				t.Fatal("replay completed a second authentication")
			}
			current := p.authenticated(t, ctx, features, response.Cookies())
			m, err := current.MFAAuthentication().Bindings()
			s, _ := current.Bindings()
			if err != nil || m.Method != "totp" || !m.VerifiedAt.After(s.Authentication.Proof.IssuedAt) {
				t.Fatal("TOTP completion did not retain distinct actual factor time")
			}
			p.expected = p.snapshot(t, ctx, f)
			if p.selected {
				p.requireObservation(t, p.expected, "totp", m.VerifiedAt)
			} else if p.expected.exists {
				t.Fatal("default successful TOTP implicitly recorded a method")
			}
			p.completed = true
		} else if p.completed {
			// The original public TOTP handler returns a committed historical
			// replay as 409/replay, distinct from a new factor denial's 403.
			if response.StatusCode != http.StatusConflict || result.Error != "replay" || result.CommitOutcome != "committed" || result.SessionID != "" || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
				t.Fatalf("original replay denial changed: status=%d error=%q outcome=%q", response.StatusCode, result.Error, result.CommitOutcome)
			}
			p.replayed = true
		} else if response.StatusCode == http.StatusServiceUnavailable {
			p.rolledBack = true
		} else if response.StatusCode == http.StatusForbidden {
			p.denied = true
		}
	}
	if got := p.snapshot(t, ctx, f); got != p.expected {
		t.Fatal("incomplete/failed/replayed authentication replaced or renewed last successful method", path, response.StatusCode)
	}
	if path == "/v1/password/signin" && response.StatusCode == http.StatusOK && !result.SignedIn {
		p.challenged = true
		// Cross one real whole-second boundary after primary commitment. This
		// makes the verified-factor timestamp distinguishable from primary time
		// even when a native proof uses whole-second precision. No clock changes.
		timer := time.NewTimer(time.Until(time.Now().Truncate(time.Second).Add(time.Second)) + 10*time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-timer.C:
		}
	}
}

func (p *passwordTOTPLastLoginFixture) afterCompletion(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, cookies []*http.Cookie, wireCSRF string) {
	t.Helper()
	if !p.ready || !p.challenged || !p.denied || !p.rolledBack || !p.completed || !p.replayed || p.snapshot(t, ctx, f) != p.expected {
		t.Fatalf("original MFA partitions not preserved: ready=%t challenge=%t denied=%t rollback=%t completed=%t replay=%t", p.ready, p.challenged, p.denied, p.rolledBack, p.completed, p.replayed)
	}
	service, err := features.SessionLastLoginMethods()
	if !p.selected {
		if err == nil || service != nil || p.expected.exists {
			t.Fatal("default completed MFA activated durable display/tracking")
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	source := p.source(t, cookies)
	read, err := service.Read(ctx, session.LastLoginMethodReadRequest{TenantID: otpTenant, Credential: source.Credential, CorrelationID: "password-totp-last-login"})
	if err != nil || !read.Consented || !read.Resolution.Matches("totp") || read.Resolution.Matches("password") || !read.ValidUntil.After(time.Now()) {
		t.Fatal("configured get/check did not report last completed TOTP through current MFA session", err)
	}
	if p.http != nil {
		p.http.prove(t, ctx, f, features, p, cookies, wireCSRF)
		return
	}
	csrf, err := session.ParseCSRFToken(wireCSRF)
	if err != nil {
		t.Fatal(err)
	}
	command, _ := identity.NewCommandID()
	if out, err := service.Change(ctx, reference.SessionLastLoginMethodPreferenceRequest{Source: source, Proof: csrf,
		Kind: session.LastLoginMethodWithdraw, CommandID: command, CorrelationID: string(command)}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("actual completed MFA browser could not withdraw existing consent", err)
	}
	read, err = service.Read(ctx, session.LastLoginMethodReadRequest{TenantID: otpTenant, Credential: source.Credential, CorrelationID: "password-totp-last-login"})
	if err != nil || read.Consented || read.Resolution.Observed || p.snapshot(t, ctx, f).exists {
		t.Fatal("withdrawing tracking left residual method state", err)
	}
}
