package oauthhttp_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
)

// w3dSteppedClock returns base for the first calls and later from call
// number switchAt onwards, counting every read.
func w3dSteppedClock(base time.Time, switchAt int, later time.Time) (func() time.Time, *int) {
	calls := 0
	return func() time.Time {
		calls++
		if calls >= switchAt {
			return later
		}
		return base
	}, &calls
}

func w3dFacts(t *testing.T, network identityhttp.NetworkConfig, r *http.Request) identityhttp.NetworkFacts {
	t.Helper()
	resolver, err := identityhttp.NewNetworkResolver(network)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := resolver.Resolve(r)
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

func w3dPopupFixture(t *testing.T) (oauthhttp.PopupCompleteConfig, oauthhttp.Config, *popupOwner, *http.Request, *signinStartRate) {
	t.Helper()
	c, callback, owner, r := popupCompleteFixture(t)
	start, _, backend, _, _ := signinStartFixture(t)
	c.Rate = start.Rate
	return c, callback, owner, r, backend
}

func TestW3DPopupCompleteConstructorRefusesANonCanonicalOrigin(t *testing.T) {
	//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
	c, _, owner, _, backend := w3dPopupFixture(t)
	if _, err := oauthhttp.NewPopupCompleteHandler(c); err != nil {
		t.Fatal("the canonical fixture was refused", err)
	}
	c.Origin, c.Provider.RedirectURI = "https://app.example:443", "https://app.example:443/v1/oauth/callback"
	if h, err := oauthhttp.NewPopupCompleteHandler(c); err == nil || h != nil {
		t.Fatal("a default-port origin the origin guard refuses was admitted")
	}
	if owner.completes != 0 || len(backend.requests) != 0 {
		t.Fatal("construction performed admission or native work")
	}
}

func TestW3DPopupCompleteTransportRefusalsPrecedeRate(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*http.Request)
		status int
	}{
		"foreign host":   {func(r *http.Request) { r.Host = "other.example" }, http.StatusForbidden},
		"no flow cookie": {func(r *http.Request) { dropCookie(r, "__Host-identity_flow") }, http.StatusBadRequest},
		"bad flow":       {func(r *http.Request) { replaceCookie(r, "__Host-identity_flow", "short") }, http.StatusBadRequest},
		"no device":      {func(r *http.Request) { dropCookie(r, "__Host-identity_device") }, http.StatusBadRequest},
		"bad device":     {func(r *http.Request) { replaceCookie(r, "__Host-identity_device", strings.Repeat("A", 43)) }, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
			c, _, owner, r, backend := w3dPopupFixture(t)
			tc.mutate(r)
			w := servePopupComplete(t, c, r)
			requireRefusal(t, w, tc.status)
			requireNoSigninCredentials(t, w)
			if owner.completes != 0 || len(backend.requests) != 0 {
				t.Fatal("a refused transport reached rate admission or completion")
			}
		})
	}
}

func TestW3DPopupCompleteRateRefusals(t *testing.T) {
	t.Run("provider budget exhausted", func(t *testing.T) {
		//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
		c, _, owner, r, backend := w3dPopupFixture(t)
		facts := w3dFacts(t, c.Network, r)
		for range 30 {
			if admitted, err := c.Rate.AdmitProviderIP(t.Context(), facts, "identity.oauth.popup-complete", c.Provider.ID); err != nil || !admitted.Allowed {
				t.Fatal("could not fill the provider/IP budget", err)
			}
		}
		w := servePopupComplete(t, c, r)
		requireRefusal(t, w, http.StatusTooManyRequests)
		if w.Header().Get("Retry-After") != "20" || owner.completes != 0 || len(backend.requests) != 31 {
			t.Fatal("exhausted budget lost retry guidance or reached completion", w.Header().Get("Retry-After"))
		}
	})
	t.Run("rate outage", func(t *testing.T) {
		//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
		c, _, owner, r, backend := w3dPopupFixture(t)
		backend.fail = true
		w := servePopupComplete(t, c, r)
		requireRefusal(t, w, http.StatusServiceUnavailable)
		if w.Header().Get("Retry-After") != "" || owner.completes != 0 || len(backend.requests) != 1 {
			t.Fatal("rate outage fabricated retry guidance or reached completion")
		}
	})
}

func TestW3DPopupCompleteDeviceExpiryBeforeCompletion(t *testing.T) {
	// Decode reads the clock once, Admit once and Handle once.
	for name, switchAt := range map[string]int{"at admission": 2, "at handling": 3} {
		t.Run(name, func(t *testing.T) {
			c, _, owner, r, _ := w3dPopupFixture(t)
			var calls *int
			c.Now, calls = w3dSteppedClock(c.Now(), switchAt, c.Now().Add(2*time.Hour))
			w := servePopupComplete(t, c, r)
			requireRefusal(t, w, http.StatusServiceUnavailable)
			requireNoSigninCredentials(t, w)
			if owner.completes != 0 || *calls != switchAt {
				t.Fatal("an expired device reached popup completion", *calls)
			}
		})
	}
}

func TestW3DPopupCompleteEarlyMiddlewareCommitSkipsCompletion(t *testing.T) {
	c, callback, owner, r, _ := w3dPopupFixture(t)
	owner.complete, _, _ = signinDeliveryResult(t, callback, session.BrowserSession)
	h, err := oauthhttp.NewPopupCompleteHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "early-commit", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			next.ServeHTTP(w, r)
		})
	}}}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	bound.ServeHTTP(w, r)
	requireNoSigninCredentials(t, w)
	if w.Code != http.StatusServiceUnavailable || owner.completes != 0 {
		t.Fatal("an early middleware commit reached popup completion", w.Code, owner.completes)
	}
}

func TestW3DPopupCompleteWithholdsUndeliverableResults(t *testing.T) {
	for _, name := range []string{"no redirect", "device expired at commit", "foreign cookie"} {
		t.Run(name, func(t *testing.T) {
			c, callback, owner, r, _ := w3dPopupFixture(t)
			result, _, _ := signinDeliveryResult(t, callback, session.BrowserSession)
			switch name {
			case "no redirect":
				result = oauth.SigninCallbackResult{}
			case "device expired at commit":
				// Decode, Admit and Handle read base; the commit hook does not.
				c.Now, _ = w3dSteppedClock(c.Now(), 4, c.Now().Add(2*time.Hour))
			case "foreign cookie":
				result.Session.Cookie.Name = "__Host-other"
			}
			owner.complete = result
			w := servePopupComplete(t, c, r)
			requireRefusal(t, w, http.StatusServiceUnavailable)
			requireNoSigninCredentials(t, w)
			if owner.completes != 1 {
				t.Fatal("completion was not reached exactly once", owner.completes)
			}
		})
	}
}

func TestW3DSigninTokenConstructorRefusesANonCanonicalOrigin(t *testing.T) {
	c, _, _, _, _ := signinTokenFixture(t)
	if _, err := oauthhttp.NewSigninTokenHandler(c); err != nil {
		t.Fatal("the canonical fixture was refused", err)
	}
	c.Origin, c.Provider.RedirectURI = "https://app.example:443", "https://app.example:443/v1/oauth/callback"
	if h, err := oauthhttp.NewSigninTokenHandler(c); err == nil || h != nil {
		t.Fatal("a default-port origin the origin guard refuses was admitted")
	}
}

func TestW3DSigninTokenBrowserRefusalsPrecedeRate(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(*http.Request)
		status int
	}{
		"bad flow":   {func(r *http.Request) { replaceCookie(r, "__Host-identity_flow", "short") }, http.StatusBadRequest},
		"no device":  {func(r *http.Request) { dropCookie(r, "__Host-identity_device") }, http.StatusBadRequest},
		"bad device": {func(r *http.Request) { replaceCookie(r, "__Host-identity_device", strings.Repeat("A", 43)) }, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			c, requests, source, owner, r, _ := signinTokenRateFixture(t)
			tc.mutate(r)
			w := serveSigninToken(t, c.SigninTokenConfig, r)
			requireRefusal(t, w, tc.status)
			requireNoSigninCredentials(t, w)
			if requests() != 0 || source.sources != 0 || owner.calls != 0 {
				t.Fatal("a refused browser reached rate admission or attribution")
			}
		})
	}
}

type w3dForeignSource struct {
	calls  int
	source oauth.CallbackRateContext
}

func (s *w3dForeignSource) SigninCallbackRateSource(context.Context, oauth.SigninCallbackRequest) (oauth.CallbackRateContext, error) {
	s.calls++
	return s.source, nil
}

func TestW3DSigninTokenAdmissionRefusals(t *testing.T) {
	t.Run("rate outage", func(t *testing.T) {
		c, requests, source, owner, r, _ := signinTokenRateFixture(t)
		c.Rate = nil
		//glippy:ignore resource-not-closed -- borrowed backend is closed by signinStartFixture's registered cleanup
		start, _, backend, _, _ := signinStartFixture(t)
		c.Rate = start.Rate
		backend.fail = true
		w := serveSigninToken(t, c.SigninTokenConfig, r)
		requireRefusal(t, w, http.StatusServiceUnavailable)
		if len(backend.requests) != 1 || requests() != 0 || source.sources != 0 || owner.calls != 0 || w.Header().Get("Retry-After") != "" {
			t.Fatal("a rate outage reached attribution or fabricated retry guidance")
		}
	})
	t.Run("noncanonical state", func(t *testing.T) {
		c, requests, source, owner, r, _ := signinTokenRateFixture(t)
		body := `{"state":"` + strings.Repeat("A", 42) + `B","idToken":"header.payload.signature","audience":"com.example.ios"}`
		r.Body, r.ContentLength = io.NopCloser(strings.NewReader(body)), int64(len(body))
		w := serveSigninToken(t, c.SigninTokenConfig, r)
		requireRefusal(t, w, http.StatusBadRequest)
		if requests() != 0 || source.sources != 0 || owner.calls != 0 {
			t.Fatal("a noncanonical state reached rate admission", requests())
		}
	})
	t.Run("foreign provider", func(t *testing.T) {
		c, requests, _, owner, r, _ := signinTokenRateFixture(t)
		source := &w3dForeignSource{source: oauth.CallbackRateContext{ProviderID: "other", TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", Lifetime: 5 * time.Minute}}
		c.Source = source
		w := serveSigninToken(t, c.SigninTokenConfig, r)
		requireRefusal(t, w, http.StatusForbidden)
		if source.calls != 1 || requests() != 1 || owner.calls != 0 {
			t.Fatal("a foreign provider reached the transaction budget or completion", requests())
		}
	})
	t.Run("transaction budget exhausted", func(t *testing.T) {
		c, requests, source, owner, r, _ := signinTokenRateFixture(t)
		facts := w3dFacts(t, c.Network, r)
		for range 10 {
			if admitted, err := c.Rate.AdmitProviderTransaction(t.Context(), facts, "identity.oauth.signin-token", c.Provider.ID, "AQEBAQEBAQEBAQEBAQEBAQ", 5*time.Minute); err != nil || !admitted.Allowed {
				t.Fatal("could not fill the transaction budget", err)
			}
		}
		before := requests()
		w := serveSigninToken(t, c.SigninTokenConfig, r)
		requireRefusal(t, w, http.StatusTooManyRequests)
		if w.Header().Get("Retry-After") == "" || source.sources != 1 || owner.calls != 0 || requests() != before+2 {
			t.Fatal("an exhausted transaction reached completion or lost retry guidance", requests()-before)
		}
	})
}

func TestW3DSigninTokenWithholdsUndeliverableResults(t *testing.T) {
	for _, name := range []string{"no redirect", "device expired at commit", "foreign cookie"} {
		t.Run(name, func(t *testing.T) {
			c, callback, _, owner, r := signinTokenFixture(t)
			result, _, _ := signinDeliveryResult(t, callback, session.BrowserSession)
			switch name {
			case "no redirect":
				result = oauth.SigninCallbackResult{}
			case "device expired at commit":
				// Decode and Handle read base; the commit hook does not.
				c.Now, _ = w3dSteppedClock(c.Now(), 3, c.Now().Add(2*time.Hour))
			case "foreign cookie":
				result.Session.Cookie.Name = "__Host-other"
			}
			owner.result = result
			w := serveSigninToken(t, c, r)
			requireRefusal(t, w, http.StatusServiceUnavailable)
			requireNoSigninCredentials(t, w)
			if owner.calls != 1 {
				t.Fatal("completion was not reached exactly once", owner.calls)
			}
		})
	}
}

func TestW3DSigninTokenRefusesAnUndeliverableMFAChallenge(t *testing.T) {
	for _, name := range []string{"expired", "spent proof", "oversized proof"} {
		t.Run(name, func(t *testing.T) {
			c, callback, _, owner, r := signinTokenFixture(t)
			c.MFA = true
			issued := c.Now()
			if name == "expired" {
				issued = issued.Add(-2 * time.Minute)
			}
			challenge, wire := signinTokenMFAChallenge(t, issued, callback.CallbackAllowlist[0], true)
			if name == "oversized proof" {
				challenge, wire = w3dOversizedMFAChallenge(t, issued, callback.CallbackAllowlist[0])
			}
			if name == "spent proof" {
				if err := challenge.Proof.Transfer(t.Context(), func(context.Context, []byte) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			owner.result = oauth.SigninCallbackResult{MFA: &challenge}
			w := serveSigninToken(t, c, r)
			requireRefusal(t, w, http.StatusServiceUnavailable)
			if w.Header().Get("X-MFA-Token") != "" || strings.Contains(w.Body.String(), wire) || owner.calls != 1 {
				t.Fatal("an undeliverable challenge disclosed its continuation")
			}
		})
	}
}

// w3dOversizedMFAChallenge seals a valid continuation whose proof wire is
// longer than the 4096 bytes X-MFA-Token may carry.
func w3dOversizedMFAChallenge(t *testing.T, now time.Time, callback string) (oauth.SigninMFAChallenge, string) {
	t.Helper()
	signer, err := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	audiences := make([]string, 16)
	for i := range audiences {
		audiences[i] = strings.Repeat(string(rune('a'+i)), 250)
	}
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "AwMDAwMDAwMDAwMDAwMDAw", Issuer: "https://issuer.test", Tenant: "tenant", Subject: "user-a", Audiences: audiences, Resource: "mfa/continuations/AwMDAwMDAwMDAwMDAwMDAw", Operation: "identity.mfa.complete", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(wire) <= 4096 {
		t.Fatal("the proof wire is not oversized", len(wire))
	}
	validated, err := oauth.NewValidatedCallbackURL(callback, []string{callback})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	out, err := oauth.NewSigninMFAChallenge(oauth.SigninMFAChallenge{SigninCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", ContinuationID: "AwMDAwMDAwMDAwMDAwMDAw", Methods: []string{"totp"}, ExpiresAt: now.Add(time.Minute), Callback: validated, Proof: proof}, true)
	if err != nil {
		t.Fatal(err)
	}
	return out, wire
}
