//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

const referenceCompanionCookieName = "__Host-identity_session_cache"

type referenceCookieCompanionProof struct {
	persistent bool
	primary    referenceSessionCacheProof
}

func TestReferencePostgresCookieCompanion(t *testing.T) {
	for _, profile := range []struct {
		name       string
		persistent bool
	}{{name: "browser"}, {name: "persistent", persistent: true}} {
		t.Run(profile.name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline:       true,
				sessionCookieCompanion: &referenceCookieCompanionProof{persistent: profile.persistent},
			})
		})
	}
}

func (*referenceCookieCompanionProof) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	attributes, err := c.Session.Native.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal("missing original password-session cookie policy")
	}
	policy, err := session.NewCookiePolicy(session.CookieConfig{Name: referenceCompanionCookieName, SameSite: attributes.SameSite})
	if err != nil {
		t.Fatal("could not select the companion policy")
	}
	c.HTTPSession.CompanionCache = &reference.HTTPSessionCookieCacheConfiguration{
		Cookie: policy, MaximumCookieBytes: 3800,
		Codec: session.EncryptedCacheConfig{
			Issuer: "deployment", Environment: "reference-test", DeploymentEpoch: 1,
			KeyReference: "issue-envelope", MaximumAge: 3 * time.Second, MaximumBytes: 32768,
		},
	}
}

func (p *referenceCookieCompanionProof) prove(t *testing.T, ctx context.Context, c reference.StoreConfiguration, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, csrf string) {
	t.Helper()
	if len(cookies) != 1 || c.HTTPSession.CompanionCache == nil {
		t.Fatal("companion cache requires the ordinary original password cookie")
	}
	remember := session.BrowserSession
	if p.persistent {
		remember = session.PersistentSession
	}
	selected := c.HTTPSession.CompanionCache
	proveReferenceCookieCacheHTTPS(t, ctx, client, base, origin, otpTenant, user, cookies[0], csrf,
		session.CookieCacheConfig{Credential: c.Session.Native.Cookie, Cache: selected.Cookie, MaximumCookieBytes: selected.MaximumCookieBytes},
		remember, p.primary.reads.Load, selected.Codec.MaximumAge)
}

// Invoke from the existing afterEmailSignin hook with the genuine password
// credential and synchronizer. The caller selects the ordinary companion-cache
// profile, supplies its resolved remember choice, and owns the runtime clock and
// authoritative lookup/fallback observations. This helper neither creates a
// server nor changes the session, cache provider, clock or database configuration.
// Successful signout consumes this session; subsequent fixture work needs its own
// normal signin.
func proveReferenceCookieCacheHTTPS(t *testing.T, ctx context.Context, client *http.Client, base, origin string, tenant identity.TenantID, user identity.UserID, originalCookie *http.Cookie, originalCSRF string, cachePolicy session.CookieCacheConfig, remember session.RememberChoice, primaryReads func() int64, maximumAge time.Duration) {
	t.Helper()
	authority, err := url.Parse(origin)
	if err != nil || authority.Scheme != "https" || authority.Host == "" || authority.User != nil || authority.Path != "" || authority.RawQuery != "" || authority.ForceQuery || authority.Fragment != "" {
		t.Fatal("companion-cache proof requires an exact mapped HTTPS origin")
	}
	endpoint, err := url.Parse(base)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" || ctx == nil || client == nil || originalCookie == nil || tenant == "" || user == "" {
		t.Fatal("companion-cache proof requires the genuine reference HTTPS transport and subject")
	}
	originalDeletion, err := cachePolicy.Credential.DeletionAttributes()
	if err != nil {
		t.Fatal("companion-cache proof requires the explicit original-cookie policy")
	}
	companionDeletion, err := cachePolicy.Cache.DeletionAttributes()
	if err != nil || companionDeletion.Name == originalDeletion.Name || companionDeletion.SameSite != originalDeletion.SameSite || cachePolicy.MaximumCookieBytes < 512 || cachePolicy.MaximumCookieBytes > 3800 {
		t.Fatal("companion-cache proof requires distinct matching bounded cookie policies")
	}
	if remember != session.BrowserSession && remember != session.PersistentSession {
		t.Fatal("companion-cache proof requires the resolved session remember choice")
	}
	original := *originalCookie
	if original.Name != originalDeletion.Name || original.Value == "" || original.Path != originalDeletion.Path || original.Domain != originalDeletion.Domain || original.Secure != originalDeletion.Secure || original.HttpOnly != originalDeletion.HttpOnly || original.SameSite != originalDeletion.SameSite || original.Partitioned {
		t.Fatal("genuine password cookie does not match its selected secure original scope")
	}
	if _, err := session.ParseToken(original.Value); err != nil {
		t.Fatal("companion-cache proof lacks the genuine original session credential")
	}
	if _, err := session.ParseCSRFToken(originalCSRF); err != nil {
		t.Fatal("companion-cache proof lacks the genuine original synchronizer")
	}
	if remember == session.BrowserSession && (original.MaxAge != 0 || !original.Expires.IsZero()) || remember == session.PersistentSession && (original.MaxAge <= 0 || original.Expires.IsZero()) {
		t.Fatal("original password cookie does not preserve the governing remember choice")
	}
	expectedDeletions := map[string]string{
		originalDeletion.Name:  originalDeletion.String(),
		companionDeletion.Name: companionDeletion.String() + "; Priority=High",
	}

	// Retain the fixture's TLS/dial behavior, but prevent ambient jar cookies and
	// redirects from supplying custody that an individual assertion omitted.
	transport := *client
	transport.Jar = nil
	if transport.Timeout == 0 || transport.Timeout > 5*time.Second {
		transport.Timeout = 5 * time.Second
	}
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	privateValues := []string{original.Value, originalCSRF}
	call := func(method, path, csrf string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("{}")
		}
		request, err := http.NewRequestWithContext(ctx, method, base+path, body)
		if err != nil {
			t.Fatal("companion-cache HTTPS request construction failed")
		}
		request.Host = authority.Host
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		if method == http.MethodPost {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-CSRF-Token", csrf)
		}
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("companion-cache reference HTTPS request failed")
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		mediaType, _, mediaErr := mime.ParseMediaType(response.Header.Get("Content-Type"))
		if readErr != nil || closeErr != nil || len(payload) > 16384 || !json.Valid(payload) || mediaErr != nil || mediaType != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("companion-cache response lost bounded cleanup, JSON or privacy protections")
		}
		if response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("Authorization") != "" {
			t.Fatal("companion-cache response unexpectedly issued authentication material")
		}
		for _, secret := range privateValues {
			if secret != "" && bytes.Contains(payload, []byte(secret)) {
				t.Fatal("companion-cache JSON disclosed credential, synchronizer or ciphertext custody")
			}
		}
		return response, payload
	}
	decodeRead := func(response *http.Response, payload []byte) sessionhttp.GetResponse {
		t.Helper()
		var result sessionhttp.GetResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &result) != nil {
			t.Fatal("companion-cache ordinary session GET failed")
		}
		return result
	}
	companionFrom := func(response *http.Response, payload []byte, expiresAt time.Time, required bool) *http.Cookie {
		t.Helper()
		headers := response.Header.Values("Set-Cookie")
		if len(headers) == 0 && !required {
			return nil
		}
		if len(headers) != 1 || len(headers[0]) > cachePolicy.MaximumCookieBytes {
			t.Fatal("authenticated cache GET did not issue exactly one bounded companion without an original reissue")
		}
		cookie, err := http.ParseSetCookie(headers[0])
		if err != nil || cookie.Name != companionDeletion.Name || cookie.Value == "" || cookie.Name == original.Name || cookie.Path != companionDeletion.Path || cookie.Domain != companionDeletion.Domain || cookie.Secure != companionDeletion.Secure || cookie.HttpOnly != companionDeletion.HttpOnly || cookie.SameSite != companionDeletion.SameSite || cookie.Partitioned || !strings.HasSuffix(headers[0], "; Priority=High") {
			t.Fatal("authenticated cache GET changed the expected companion scope or security policy")
		}
		if remember == session.BrowserSession && (cookie.MaxAge != 0 || !cookie.Expires.IsZero()) || remember == session.PersistentSession && (cookie.MaxAge <= 0 || cookie.MaxAge > 300 || cookie.Expires.IsZero() || cookie.Expires.After(expiresAt)) {
			t.Fatal("companion persistence exceeded its original session or remember policy")
		}
		if bytes.Contains(payload, []byte(cookie.Value)) {
			t.Fatal("session GET disclosed the issued companion in its JSON projection")
		}
		privateValues = append(privateValues, cookie.Value)
		return cookie
	}

	beforeCold := primaryReads()
	response, payload := call(http.MethodGet, "/v1/session/get", "", []*http.Cookie{&original})
	lastPossibleCacheUse := time.Now().Add(maximumAge)
	if primaryReads() != beforeCold+1 {
		t.Fatal("cold companion read did not use the single primary authority")
	}
	baseline := decodeRead(response, payload)
	if !baseline.Authenticated || baseline.Principal == nil || baseline.Principal.TenantID != tenant || baseline.Principal.UserID != user || baseline.Session == nil || baseline.Session.ID == "" || baseline.Anonymous != nil {
		t.Fatal("primary cache GET did not retain the exact genuine password identity")
	}
	version := response.Header.Get("X-Session-Version")
	parsedVersion, err := strconv.ParseUint(version, 10, 64)
	if err != nil || parsedVersion == 0 || version != strconv.FormatUint(parsedVersion, 10) {
		t.Fatal("primary cache GET omitted its canonical original session version")
	}
	companion := companionFrom(response, payload, baseline.Session.ExpiresAt, true)
	originalPair := []*http.Cookie{&original, companion}

	beforeUnowned := primaryReads()
	response, payload = call(http.MethodGet, "/v1/session/get", "", []*http.Cookie{companion})
	deniedRead := decodeRead(response, payload)
	if deniedRead.Authenticated || deniedRead.Principal != nil || deniedRead.Session != nil || deniedRead.Anonymous != nil || deniedRead.Enrichment != nil || deniedRead.NeedsRefresh || deniedRead.RefreshEligibleAt != nil || response.Header.Get("X-Session-Version") != "" || len(response.Header.Values("Set-Cookie")) != 0 || primaryReads() != beforeUnowned {
		t.Fatal("companion alone authenticated, disclosed owner metadata or issued cookie custody")
	}
	assertWarm := func() {
		t.Helper()
		before := primaryReads()
		response, payload := call(http.MethodGet, "/v1/session/get", "", originalPair)
		current := decodeRead(response, payload)
		if !current.Authenticated || !reflect.DeepEqual(current.Principal, baseline.Principal) || !reflect.DeepEqual(current.Session, baseline.Session) || response.Header.Get("X-Session-Version") != version || current.Anonymous != nil || primaryReads() != before {
			t.Fatal("warm cache GET changed the exact original identity, session, lifetime or version")
		}
		// A handler may reseal genuine retained admission, but neither a new
		// original credential nor a different companion scope is permitted.
		companionFrom(response, payload, baseline.Session.ExpiresAt, false)
	}
	assertWarm()
	beforeFallback := primaryReads()
	invalid := *companion
	invalid.Value = "invalid-companion"
	response, payload = call(http.MethodGet, "/v1/session/get", "", []*http.Cookie{&original, &invalid})
	fallback := decodeRead(response, payload)
	if !fallback.Authenticated || !reflect.DeepEqual(fallback.Session, baseline.Session) || primaryReads() != beforeFallback+1 {
		t.Fatal("invalid companion did not fall back once to the original primary session")
	}
	companionFrom(response, payload, baseline.Session.ExpiresAt, true)

	wrong, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal("independent wrong synchronizer generation failed")
	}
	wrongCSRF, err := wrong.Reveal()
	if err != nil || wrongCSRF == originalCSRF {
		t.Fatal("independent synchronizer did not provide distinct wrong-CSRF input")
	}
	privateValues = append(privateValues, wrongCSRF)
	response, payload = call(http.MethodPost, "/v1/session/signout", wrongCSRF, originalPair)
	var deniedSignout sessionhttp.SignOutResponse
	if response.StatusCode != http.StatusForbidden || json.Unmarshal(payload, &deniedSignout) != nil || deniedSignout.SignedOut || deniedSignout.ClearBearer || len(response.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("wrong-CSRF signout succeeded or cleared original/companion custody")
	}
	assertWarm()

	response, payload = call(http.MethodPost, "/v1/session/signout", originalCSRF, originalPair)
	var signedOut sessionhttp.SignOutResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &signedOut) != nil || !signedOut.SignedOut || signedOut.ClearBearer || signedOut.Error != "" || signedOut.CommitOutcome != "committed" || signedOut.Recovery == nil || signedOut.Recovery.RecordID != baseline.Session.ID || signedOut.Recovery.TenantID != tenant || signedOut.Recovery.UserID != user || signedOut.Recovery.OperationID != "identity.session.revoke-one" {
		t.Fatal("correct original-CSRF signout did not commit the exact native session revocation")
	}
	headers := response.Header.Values("Set-Cookie")
	if len(headers) != len(expectedDeletions) {
		t.Fatal("native signout did not clear exactly the independently selected cookie scopes")
	}
	seen := make(map[string]bool, len(headers))
	for _, header := range headers {
		cookie, err := http.ParseSetCookie(header)
		if err != nil || seen[cookie.Name] || expectedDeletions[cookie.Name] != header {
			t.Fatal("native signout changed, duplicated or omitted an exact selected deletion tuple")
		}
		seen[cookie.Name] = true
	}
	wait := time.NewTimer(time.Until(lastPossibleCacheUse))
	defer wait.Stop()
	select {
	case <-wait.C:
	case <-ctx.Done():
		t.Fatal("original companion lifetime exceeded the runtime proof budget")
	}
	beforeRevoked := primaryReads()
	response, payload = call(http.MethodGet, "/v1/session/get", "", originalPair)
	after := decodeRead(response, payload)
	if after.Authenticated || after.Principal != nil || after.Session != nil || len(response.Cookies()) != 0 || primaryReads() != beforeRevoked+1 {
		t.Fatal("expired former companion did not fall back to revoked primary authority")
	}
}
