package session_test

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/session"
)

func statelessKey(t testing.TB, id string, value byte) (session.StatelessSessionKey, ed25519.PrivateKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	var wrapping [32]byte
	wrapping[0] = value
	return session.StatelessSessionKey{ID: id, VerificationKey: public, WrappingKey: wrapping}, private
}

func statelessFixture(t testing.TB) (session.StatelessSessionConfig, session.GetRequest, *mutableIssueClock, *session.SessionObservation) {
	t.Helper()
	source, request, clock, observed, _, _ := validationFixture(t)
	spec, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-offline-session", SameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	key, private := statelessKey(t, "key-a", 1)
	return session.StatelessSessionConfig{
		Use: session.StatelessCompatibilityRead, Issuer: "test-issuer", Environment: "test", Audience: spec.Audience,
		Clock: clock, Cookie: policy, MaximumAge: 15 * time.Minute, MaximumCookieBytes: 3800,
		Keys: []session.StatelessSessionKey{key}, SigningKeyID: key.ID, SigningKey: private, Source: source,
	}, request, clock, observed
}

func issueStatelessCookie(t testing.TB, codec *session.StatelessSessionCodec, request session.GetRequest) *http.Cookie {
	t.Helper()
	issued, err := codec.IssueCookie(t.Context(), request)
	if err != nil {
		t.Fatal("could not issue offline credential", err)
	}
	header, err := issued.HeaderValue()
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := http.ParseSetCookie(header)
	if err != nil || cookie.Value == "" {
		t.Fatal("invalid offline Set-Cookie", err)
	}
	return cookie
}

func TestStatelessSessionSeparateVerifierAndOriginalExpiry(t *testing.T) {
	ctx := t.Context()
	cfg, request, clock, observed := statelessFixture(t)
	start := clock.now
	spec, _ := observed.Session.Bindings()
	issuer, err := session.NewStatelessSessionCodec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cookie := issueStatelessCookie(t, issuer, request)
	if cookie.Name != "__Host-offline-session" || cookie.Domain != "" || cookie.Path != "/" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
		t.Fatal("browser cookie policy drifted")
	}
	if _, err := session.ParseToken(cookie.Value); err == nil {
		t.Fatal("offline credential also parsed as ordinary opaque bearer")
	}
	// This verifier has no primary reader and no signing secret. An inactive
	// backing fixture cannot affect its explicitly offline compatibility result.
	cfg.Source, cfg.SigningKeyID, cfg.SigningKey = nil, "", nil
	verifier, err := session.NewStatelessSessionCodec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	observed.Active = false
	var scope session.StatelessSessionScope
	allow := func(got session.StatelessSessionScope) session.AuthoritySnapshot { scope = got; return spec.Authority }
	clock.now = start.Add(3 * time.Minute)
	view, err := verifier.Verify(ctx, request.TenantID, []string{cookie.Value}, allow)
	if err != nil || view.Scope != scope || scope.TenantID != spec.TenantID || scope.UserID != spec.UserID || scope.FamilyID != spec.FamilyID || scope.SessionID != spec.SessionID || view.Version != spec.Version || view.FamilyVersion != spec.FamilyVersion || view.Remember != session.BrowserSession || !view.AuthenticatedAt.Equal(spec.Authentication.Proof.IssuedAt) || !view.ExpiresAt.Equal(start.Add(15*time.Minute)) {
		t.Fatal("original principal or profile expiry not preserved", err)
	}
	clock.now = view.ExpiresAt
	if _, err = verifier.Verify(ctx, request.TenantID, []string{cookie.Value}, allow); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("accepted the exclusive original expiry", err)
	}
	if _, err = issuer.IssueCookie(ctx, request); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("issued without active primary authority", err)
	}
}

func TestStatelessSessionBindingAndRotation(t *testing.T) {
	ctx := t.Context()
	cfg, request, clock, observed := statelessFixture(t)
	issuer, err := session.NewStatelessSessionCodec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cookie := issueStatelessCookie(t, issuer, request)
	allow := func(session.StatelessSessionScope) session.AuthoritySnapshot { return observed.Current }
	verify := func(c *session.StatelessSessionCodec, values ...string) error {
		_, err := c.Verify(ctx, request.TenantID, values, allow)
		return err
	}
	clock.now = clock.now.Add(time.Second)
	newKey, newSigner := statelessKey(t, "key-b", 2)
	cfg.Keys = append(cfg.Keys, newKey)
	cfg.SigningKeyID, cfg.SigningKey = newKey.ID, newSigner
	rotated, err := session.NewStatelessSessionCodec(cfg)
	if err != nil || verify(rotated, cookie.Value) != nil {
		t.Fatal("overlapping rotation rejected original cookie", err)
	}
	newCookie := issueStatelessCookie(t, rotated, request)
	if verify(rotated, newCookie.Value) != nil || !errors.Is(verify(issuer, newCookie.Value), session.ErrUnauthenticated) {
		t.Fatal("new cookie was not bound to the selected rotation key")
	}
	cfg.Keys = cfg.Keys[1:]
	retired, err := session.NewStatelessSessionCodec(cfg)
	if err != nil || !errors.Is(verify(retired, cookie.Value), session.ErrUnauthenticated) || verify(retired, newCookie.Value) != nil {
		t.Fatal("retired key still accepted or current key was rejected", err)
	}
	for _, vals := range [][]string{nil, {cookie.Value, cookie.Value}, {"x" + cookie.Value}, {cookie.Value + "="}, {strings.Repeat("x", 3801)}} {
		if !errors.Is(verify(rotated, vals...), session.ErrUnauthenticated) {
			t.Fatal("invalid or ambiguous cookie accepted")
		}
	}
	if _, err := rotated.Verify(ctx, "other-tenant", []string{cookie.Value}, allow); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("cross-tenant cookie accepted", err)
	}
	parts := strings.Split(newCookie.Value, ".")
	ciphertext, _ := base64.RawURLEncoding.DecodeString(parts[1])
	ciphertext[len(ciphertext)-1] ^= 1
	parts[1] = base64.RawURLEncoding.EncodeToString(ciphertext)
	if !errors.Is(verify(rotated, strings.Join(parts, ".")), session.ErrUnauthenticated) {
		t.Fatal("modified authenticated ciphertext was accepted")
	}
	wrongWrapping := cfg
	wrongWrapping.Keys = append([]session.StatelessSessionKey(nil), cfg.Keys...)
	wrongWrapping.Keys[0].WrappingKey[1]++
	wrong, err := session.NewStatelessSessionCodec(wrongWrapping)
	if err != nil || !errors.Is(verify(wrong, newCookie.Value), session.ErrUnauthenticated) {
		t.Fatal("correct signature accepted with incorrect decryption key", err)
	}
	for _, field := range []string{"issuer", "environment", "audience", "cookie"} {
		other := cfg
		other.Source, other.SigningKeyID, other.SigningKey = nil, "", nil
		switch field {
		case "issuer":
			other.Issuer = "other"
		case "environment":
			other.Environment = "other"
		case "audience":
			other.Audience = "other"
		case "cookie":
			other.Cookie, _ = session.NewCookiePolicy(session.CookieConfig{Name: "__Host-other", SameSite: http.SameSiteStrictMode})
		}
		verifier, err := session.NewStatelessSessionCodec(other)
		if err != nil || !errors.Is(verify(verifier, newCookie.Value), session.ErrUnauthenticated) {
			t.Fatal("wrong configured scope was accepted", field, err)
		}
	}
	prior, _ := observed.Current.Bindings()
	for _, change := range []func(*session.AuthoritySnapshotSpec){func(s *session.AuthoritySnapshotSpec) { s.Global.Version++ }, func(s *session.AuthoritySnapshotSpec) { s.User.Version++ }, func(s *session.AuthoritySnapshotSpec) { s.SessionFamily.Version++ }, func(s *session.AuthoritySnapshotSpec) { s.Authorization.ScopeKey = "other-policy" }} {
		changed := prior
		change(&changed)
		observed.Current, _ = session.NewAuthoritySnapshot(changed)
		if !errors.Is(verify(rotated, newCookie.Value), session.ErrUnauthenticated) {
			t.Fatal("changed offline authority vector accepted")
		}
	}
	observed.Current = session.AuthoritySnapshot{}
	if !errors.Is(verify(rotated, newCookie.Value), session.ErrUnauthenticated) {
		t.Fatal("missing current offline vector accepted")
	}
	cfg.Use = session.StatelessSessionUse(0)
	if _, err := session.NewStatelessSessionCodec(cfg); !errors.Is(err, session.ErrInvalidPolicy) {
		t.Fatal("implicit compatibility mode was accepted", err)
	}
}

func TestStatelessSessionRetainsIdleExpiryAndPersistentChoice(t *testing.T) {
	cfg, request, clock, observed := statelessFixture(t)
	spec, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	lifetime := config()
	lifetime.IdleTTL = 5 * time.Minute
	lifetime.RefreshAfter = time.Minute
	spec.Remember, err = session.ResolveRememberPolicy(session.PersistentSession, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	observed.Session, err = session.NewSession(spec)
	if err != nil {
		t.Fatal(err)
	}
	clock.now = spec.IssuedAt.Add(4 * time.Minute)
	observed.ReadStartedAt, observed.ValidUntil = clock.now, clock.now.Add(20*time.Second)
	codec, err := session.NewStatelessSessionCodec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cookie := issueStatelessCookie(t, codec, request)
	wantExpiry := spec.LastActivityAt.Add(5 * time.Minute)
	if cookie.MaxAge != 60 || !cookie.Expires.Equal(wantExpiry) {
		t.Fatal("persistent cookie exceeded remaining idle lifetime")
	}
	values := []string{cookie.Value}
	local := func(session.StatelessSessionScope) session.AuthoritySnapshot { return spec.Authority }
	view, err := codec.Verify(t.Context(), request.TenantID, values, local)
	if err != nil || view.Remember != session.PersistentSession || !view.ExpiresAt.Equal(wantExpiry) {
		t.Fatal("persistent compatibility view did not retain original expiry", err)
	}
	late := func(session.StatelessSessionScope) session.AuthoritySnapshot {
		clock.now = wantExpiry
		return spec.Authority
	}
	if _, err = codec.Verify(t.Context(), request.TenantID, values, late); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("verification crossed original expiry", err)
	}
}

func TestStatelessSessionCookieBudgetAndDiagnostics(t *testing.T) {
	cfg, request, _, _ := statelessFixture(t)
	codec, err := session.NewStatelessSessionCodec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := codec.IssueCookie(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	header, err := issued.HeaderValue()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fmt.Sprintf("%#v", issued), header) || strings.Contains(fmt.Sprintf("%#v", cfg), cfg.SigningKeyID) {
		t.Fatal("implicit formatting exposed credential configuration")
	}
	if _, err = json.Marshal(issued); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("credential was implicitly serialized", err)
	}
	cfg.MaximumCookieBytes = len(header) - 1
	smaller, err := session.NewStatelessSessionCodec(cfg)
	if err != nil {
		t.Fatal(err)
	}
	denied, err := smaller.IssueCookie(t.Context(), request)
	if !errors.Is(err, session.ErrInvalidInput) || denied != (session.StatelessSessionCookie{}) {
		t.Fatal("oversized Set-Cookie was not denied", err)
	}
}

func TestStatelessSessionRejectsCookiePolicyWithNoTimeForSealing(t *testing.T) {
	cfg, _, _, _ := statelessFixture(t)
	cfg.MaximumAge = time.Second
	if _, err := session.NewStatelessSessionCodec(cfg); !errors.Is(err, session.ErrInvalidPolicy) {
		t.Fatal("profile selected a lifetime with no time to seal a persistent cookie", err)
	}
}

func FuzzStatelessSessionVerify(f *testing.F) {
	cfg, request, _, observed := statelessFixture(f)
	codec, err := session.NewStatelessSessionCodec(cfg)
	if err != nil {
		f.Fatal(err)
	}
	issued := issueStatelessCookie(f, codec, request)
	f.Add(issued.Value)
	f.Add("")
	f.Add("key-a.bad.invalid")
	f.Fuzz(func(t *testing.T, wire string) {
		local := func(session.StatelessSessionScope) session.AuthoritySnapshot { return observed.Current }
		view, err := codec.Verify(t.Context(), request.TenantID, []string{wire}, local)
		if wire == issued.Value && (err != nil || view.Scope.TenantID != request.TenantID) {
			t.Fatal("exact issued cookie rejected", err)
		}
		if wire != issued.Value && (err == nil || view != (session.StatelessSessionView{})) {
			t.Fatal("different credential accepted")
		}
	})
}
