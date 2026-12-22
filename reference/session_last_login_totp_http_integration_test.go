//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

type passwordTOTPHTTPPreferencesFixture struct {
	client                                     *http.Client
	base, origin, initialProof, initialCommand string
	// lease is the shortened session coordinator lease that bounds how long a
	// rolled-back attempt holds its request key.
	lease time.Duration
}

func TestReferencePostgresPasswordTOTPHTTPDurablePreferencesHTTPS(t *testing.T) {
	requireReferenceAuthorizationPreloginCluster(t)
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		sessionDurableLastLoginHTTP: true,
		passwordTOTPLastLogin:       &passwordTOTPLastLoginFixture{selected: true, http: new(passwordTOTPHTTPPreferencesFixture)},
	}, true)
}

func (p *passwordTOTPHTTPPreferencesFixture) call(t *testing.T, ctx context.Context, method, action, origin, csrf, key string, cookies []*http.Cookie, want int) map[string]any {
	t.Helper()
	var body io.Reader
	if method == http.MethodPost {
		body = strings.NewReader("{}")
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+durableLastLoginHTTPPrefix+action, body)
	if err != nil {
		t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/json")
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
	}
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	response, err := p.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	wire, err := io.ReadAll(io.LimitReader(response.Body, 16*1024+1))
	if err != nil || len(wire) > 16*1024 {
		t.Fatal("unbounded TOTP preference response", err)
	}
	protected := len(response.Cookies()) == 0 && response.Header.Get("X-CSRF-Token") == "" && strings.Contains(response.Header.Get("Cache-Control"), "no-store")
	if method == http.MethodPost && origin != "" && origin != p.origin && want == http.StatusForbidden {
		// The existing outer CORS owner denies before the native JSON handler.
		if response.StatusCode != http.StatusForbidden || !protected || response.Header.Get("Content-Type") != "text/plain; charset=utf-8" || string(wire) != "identity.http.origin_denied\n" {
			t.Fatalf("foreign-Origin preference denial changed: status=%d exact-cors-wire=%t", response.StatusCode, string(wire) == "identity.http.origin_denied\n")
		}
		return nil
	}
	var out map[string]any
	if json.Unmarshal(wire, &out) != nil {
		kind := "non-json"
		if len(wire) == 0 {
			kind = "empty"
		} else if json.Valid(wire) {
			kind = "json-non-object"
		}
		t.Fatalf("malformed native preference response: action=%s status=%d wire=%s", action, response.StatusCode, kind)
	}
	if response.StatusCode != want || !protected {
		t.Fatalf("current TOTP durable %s status=%d want=%d error=%v outcome=%v, expected no-store and no credentials", action, response.StatusCode, want, out["error"], out["commitOutcome"])
	}
	return out
}

func (p *passwordTOTPHTTPPreferencesFixture) change(t *testing.T, ctx context.Context, action, key string, cookies []*http.Cookie, csrf string) string {
	t.Helper()
	out := p.call(t, ctx, http.MethodPost, action, p.origin, csrf, key, cookies, http.StatusOK)
	id, _ := out["commandID"].(string)
	if _, err := identity.ParseCommandID(id); err != nil || len(out) != 2 || out["commitOutcome"] != "committed" {
		t.Fatal("TOTP preference did not return only original committed outcome")
	}
	return id
}

func (p *passwordTOTPHTTPPreferencesFixture) initialConsent(t *testing.T, ctx context.Context, cookies []*http.Cookie, csrf string) {
	t.Helper()
	p.initialCommand = p.change(t, ctx, "opt-in", "totp-http-initial-consent", cookies, csrf)
}

func (p *passwordTOTPHTTPPreferencesFixture) read(t *testing.T, ctx context.Context, cookies []*http.Cookie, consent, observed bool) {
	t.Helper()
	out := p.call(t, ctx, http.MethodGet, "read?method=totp", "", "", "", cookies, http.StatusOK)
	if out["consented"] != consent || out["observed"] != observed || out["matches"] != observed || observed && (out["method"] != "totp" || len(out) != 4) || !observed && len(out) != 3 {
		t.Fatal("current TOTP HTTP get/check lost exact consent/observation")
	}
}

func (p *passwordTOTPHTTPPreferencesFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, witness *passwordTOTPLastLoginFixture, cookies []*http.Cookie, csrf string) {
	t.Helper()
	before := witness.authenticated(t, ctx, features, cookies)
	beforeSpec, _ := before.Bindings()
	beforeMFA, _ := before.MFAAuthentication().Bindings()
	p.read(t, ctx, cookies, true, true)
	original := witness.snapshot(t, ctx, f)
	p.call(t, ctx, http.MethodGet, "read", "", "", "", nil, http.StatusUnauthorized)
	for _, failure := range []struct {
		origin, proof, key string
		status             int
	}{
		{"https://foreign.example", csrf, "totp-http-denied", http.StatusForbidden},
		{p.origin, "", "totp-http-denied", http.StatusForbidden},
		{p.origin, p.initialProof, "totp-http-denied", http.StatusForbidden},
		{p.origin, csrf, "", http.StatusBadRequest},
	} {
		p.call(t, ctx, http.MethodPost, "clear", failure.origin, failure.proof, failure.key, cookies, failure.status)
		if witness.snapshot(t, ctx, f) != original {
			t.Fatal("denied HTTP preference changed the original observation")
		}
	}
	p.call(t, ctx, http.MethodPost, "opt-in", p.origin, csrf, "totp-http-initial-consent", cookies, http.StatusConflict)
	if witness.snapshot(t, ctx, f) != original {
		t.Fatal("changed current cookie borrowed original keyed consent")
	}
	const key = "totp-http-current-preferences"
	optIn := p.change(t, ctx, "opt-in", key, cookies, csrf)
	if optIn == p.initialCommand || witness.snapshot(t, ctx, f) != original {
		t.Fatal("current TOTP opt-in replaced original consent/observation")
	}
	p.read(t, ctx, cookies, true, true)
	clear := p.change(t, ctx, "clear", key, cookies, csrf)
	if clear == optIn {
		t.Fatal("clear borrowed opt-in action scope")
	}
	cleared := witness.snapshot(t, ctx, f)
	if !cleared.exists || cleared.method != "" || cleared.observed != "" || cleared.expires != "" {
		t.Fatal("current TOTP HTTP clear retained observation")
	}
	p.read(t, ctx, cookies, true, false)
	withdraw := p.change(t, ctx, "withdraw", key, cookies, csrf)
	if withdraw == optIn || withdraw == clear || witness.snapshot(t, ctx, f).exists {
		t.Fatal("current TOTP HTTP withdrawal retained privacy state or borrowed action")
	}
	p.read(t, ctx, cookies, false, false)
	for _, action := range []struct{ name, command string }{{"opt-in", optIn}, {"clear", clear}, {"withdraw", withdraw}} {
		if replay := p.change(t, ctx, action.name, key, cookies, csrf); replay != action.command {
			t.Fatal("HTTP retry replaced original command identity")
		}
		if witness.snapshot(t, ctx, f).exists {
			t.Fatal("HTTP replay restored withdrawn consent or method")
		}
		raw, err := base64.RawURLEncoding.DecodeString(action.command)
		if err != nil {
			t.Fatal(err)
		}
		var audits, events int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, raw).Scan(&audits, &events); err != nil || audits != 1 || events != 1 {
			t.Fatal("HTTP retry duplicated native audit or lifecycle", audits, events, err)
		}
	}
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_totp_http_preference_audit() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'fixture audit rejection'; END$$;
CREATE TRIGGER reject_totp_http_preference_audit BEFORE INSERT ON audit.identity_command_bindings FOR EACH ROW EXECUTE FUNCTION public.reject_totp_http_preference_audit()`); err != nil {
		t.Fatal(err)
	}
	rejecting := true
	dropRejection := func() {
		if !rejecting {
			return
		}
		rejecting = false
		if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_totp_http_preference_audit ON audit.identity_command_bindings; DROP FUNCTION public.reject_totp_http_preference_audit()`); err != nil {
			t.Error(err)
		}
	}
	defer dropRejection()
	failed := p.call(t, ctx, http.MethodPost, "opt-in", p.origin, csrf, "totp-http-audit-rollback", cookies, http.StatusServiceUnavailable)
	if failed["error"] != "unavailable" || failed["commitOutcome"] == "committed" || witness.snapshot(t, ctx, f).exists {
		t.Fatal("required native audit failure committed HTTP privacy mutation")
	}
	if id, _ := failed["commandID"].(string); id != "" {
		raw, err := base64.RawURLEncoding.DecodeString(id)
		if err != nil {
			t.Fatal(err)
		}
		var events int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1`, raw).Scan(&events); err != nil || events != 0 {
			t.Fatal("rolled-back preference left success lifecycle", err)
		}
	}
	p.read(t, ctx, cookies, false, false)
	// The rolled-back attempt keeps its durable request-key reservation until
	// the coordinator lease expires; the same key then commits exactly once.
	dropRejection()
	held := p.call(t, ctx, http.MethodPost, "opt-in", p.origin, csrf, "totp-http-audit-rollback", cookies, http.StatusConflict)
	if held["error"] != "in_progress" || witness.snapshot(t, ctx, f).exists {
		t.Fatal("audit-rollback retry did not observe the held reservation")
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(p.lease + 500*time.Millisecond):
	}
	recovered := p.change(t, ctx, "opt-in", "totp-http-audit-rollback", cookies, csrf)
	if recovered == optIn || recovered == clear || recovered == withdraw {
		t.Fatal("audit-rollback retry borrowed an earlier command")
	}
	raw, err := base64.RawURLEncoding.DecodeString(recovered)
	if err != nil {
		t.Fatal(err)
	}
	var audits, events int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, raw).Scan(&audits, &events); err != nil || audits != 1 || events != 1 {
		t.Fatal("audit-rollback retry did not commit exactly one audit and lifecycle", audits, events, err)
	}
	p.read(t, ctx, cookies, true, false)
	after := witness.authenticated(t, ctx, features, cookies)
	afterSpec, _ := after.Bindings()
	afterMFA, _ := after.MFAAuthentication().Bindings()
	if afterSpec.SessionID != beforeSpec.SessionID || afterSpec.Version != beforeSpec.Version || afterSpec.Authentication != beforeSpec.Authentication || afterMFA != beforeMFA {
		t.Fatal("HTTP privacy commands changed current original authentication or factor")
	}
}
