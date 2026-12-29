package oauthhttp_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthhttp "github.com/faustbrian/go-identity/http/oauth"

	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-identity/oauth"
)

func signinTokenMFAChallenge(t *testing.T, now time.Time, callback string, fresh bool) (oauth.SigninMFAChallenge, string) {
	t.Helper()
	signer, err := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "AwMDAwMDAwMDAwMDAwMDAw", Issuer: "https://issuer.test", Tenant: "tenant", Subject: "user-a", Audiences: []string{"identity"}, Resource: "mfa/continuations/AwMDAwMDAwMDAwMDAwMDAw", Operation: "identity.mfa.complete", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	validated, err := oauth.NewValidatedCallbackURL(callback, []string{callback})
	if err != nil {
		t.Fatal(err)
	}
	c := oauth.SigninMFAChallenge{SigninCommandID: "AQEBAQEBAQEBAQEBAQEBAQ", ContinuationID: "AwMDAwMDAwMDAwMDAwMDAw", Methods: []string{"totp"}, ExpiresAt: now.Add(time.Minute), Callback: validated, Replayed: !fresh}
	if fresh {
		c.Proof, err = capability.ParseProof(wire, capability.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
	}
	out, err := oauth.NewSigninMFAChallenge(c, fresh)
	if err != nil {
		t.Fatal(err)
	}
	return out, wire
}

func TestSigninTokenDeliversTheMFAContinuationOnlyOnAFreshCommit(t *testing.T) {
	for _, fresh := range []bool{true, false} {
		c, callback, _, owner, r := signinTokenFixture(t)
		c.MFA = true
		challenge, wire := signinTokenMFAChallenge(t, c.Now(), callback.CallbackAllowlist[0], fresh)
		owner.result = oauth.SigninCallbackResult{MFA: &challenge}
		w := serveSigninToken(t, c, r)
		var body struct {
			Status             string
			Replayed           bool
			ChallengeID        string
			ChallengeMethods   []string
			ChallengeExpiresAt string
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || body.Status != "mfa_required" || body.ChallengeID != "AwMDAwMDAwMDAwMDAwMDAw" || len(body.ChallengeMethods) != 1 || body.ChallengeMethods[0] != "totp" || body.ChallengeExpiresAt == "" || body.Replayed == fresh {
			t.Fatal("MFA continuation was not answered", fresh, w.Code, w.Body.String())
		}
		if len(w.Result().Cookies()) != 0 || w.Header().Get("X-CSRF-Token") != "" {
			t.Fatal("an MFA continuation issued a session", fresh)
		}
		if got := w.Header().Get("X-MFA-Token"); fresh && got != wire || !fresh && got != "" {
			t.Fatal("MFA bearer delivery is not reveal-once on the fresh commit", fresh, got != "")
		}
		if strings.Contains(w.Body.String(), wire) {
			t.Fatal("the MFA bearer leaked into the body")
		}
	}
}

func TestSigninTokenRefusesAnMFAContinuationItDidNotSelect(t *testing.T) {
	c, callback, _, owner, r := signinTokenFixture(t)
	challenge, wire := signinTokenMFAChallenge(t, c.Now(), callback.CallbackAllowlist[0], true)
	owner.result = oauth.SigninCallbackResult{MFA: &challenge}
	w := serveSigninToken(t, c, r)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("X-MFA-Token") != "" || strings.Contains(w.Body.String(), wire) || len(w.Result().Cookies()) != 0 {
		t.Fatal("an unselected MFA continuation was delivered", w.Code, w.Body.String())
	}
}

func TestSigninTokenRefusesAChallengeAdvertisingAnUncompletableMethod(t *testing.T) {
	c, callback, _, owner, r := signinTokenFixture(t)
	c.MFA = true
	challenge, wire := signinTokenMFAChallenge(t, c.Now(), callback.CallbackAllowlist[0], true)
	challenge.Methods = []string{"totp", "security-key"}
	owner.result = oauth.SigninCallbackResult{MFA: &challenge}
	w := serveSigninToken(t, c, r)
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("X-MFA-Token") != "" || strings.Contains(w.Body.String(), wire) || strings.Contains(w.Body.String(), "mfa_required") {
		t.Fatal("a continuation with an uncompletable method was advertised", w.Code, w.Body.String())
	}
}

func TestSigninTokenStripsAPlantedMFATokenAndDropsItOnARefusedCommit(t *testing.T) {
	for _, mode := range []string{"planted", "expired-at-commit"} {
		t.Run(mode, func(t *testing.T) {
			c, callback, _, owner, r := signinTokenFixture(t)
			c.MFA = true
			now := c.Now()
			challenge, wire := signinTokenMFAChallenge(t, now, callback.CallbackAllowlist[0], true)
			owner.result = oauth.SigninCallbackResult{MFA: &challenge}
			after := 0
			if mode == "expired-at-commit" {
				// The commit hook judges the continuation again: past its
				// expiry the bearer is never delivered.
				// Calls after native completion: the first is the response's
				// own check, the next is the commit hook's.
				c.Now = func() time.Time {
					if owner.calls == 0 {
						return now
					}
					after++
					if after < 2 {
						return now
					}
					return challenge.ExpiresAt.Add(time.Second)
				}
			}
			h, err := oauthhttp.NewSigninTokenHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			bound, err := identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "planted-mfa-token", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header()["x-mfa-token"] = []string{"planted-not-owned"}
					w.Header().Set("X-MFA-Token", "planted-canonical")
					next.ServeHTTP(w, r)
				})
			}}}})
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			bound.ServeHTTP(w, r)
			// Every spelling counts: net/http sends raw keys as they are.
			var tokens []string
			for name, values := range w.Result().Header {
				if strings.EqualFold(name, "X-MFA-Token") {
					tokens = append(tokens, values...)
				}
			}
			if mode == "planted" && (w.Code != http.StatusOK || len(tokens) != 1 || tokens[0] != wire) {
				t.Fatal("the fresh commit did not deliver exactly its own bearer", w.Code, len(tokens))
			}
			if mode == "expired-at-commit" && after < 2 {
				t.Fatal("the refusal did not come from the commit hook", after)
			}
			if mode == "expired-at-commit" && (w.Code != http.StatusServiceUnavailable || len(tokens) != 0 || strings.Contains(w.Body.String(), "mfa_required")) {
				t.Fatal("an expired continuation delivered its bearer at commit", w.Code, w.Body.String())
			}
		})
	}
}

func TestSigninTokenMFAEarlyCommitDeliversNothing(t *testing.T) {
	for _, channel := range []string{"header", "flush", "read-from"} {
		t.Run(channel, func(t *testing.T) {
			c, callback, _, owner, r := signinTokenFixture(t)
			c.MFA = true
			challenge, wire := signinTokenMFAChallenge(t, c.Now(), callback.CallbackAllowlist[0], true)
			owner.result = oauth.SigninCallbackResult{MFA: &challenge}
			h, err := oauthhttp.NewSigninTokenHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			bound, err := identityhttp.WithOperationMiddleware(h, []identityhttp.MiddlewareDescriptor{{Owner: "identity/reference", Middleware: identityhttp.Middleware{Name: "early-unowned-output", Phase: identityhttp.MiddlewareBeforeHandler, Order: 1, Handler: func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch channel {
					case "header":
						w.WriteHeader(200)
					case "flush":
						w.(http.Flusher).Flush()
					case "read-from":
						_, _ = w.(io.ReaderFrom).ReadFrom(strings.NewReader("not-owned"))
					}
					next.ServeHTTP(w, r)
				})
			}}}})
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			bound.ServeHTTP(callbackReadFromWriter{w}, r)
			if w.Code != http.StatusServiceUnavailable || w.Header().Get("X-MFA-Token") != "" || strings.Contains(w.Body.String(), wire) || strings.Contains(w.Body.String(), "mfa_required") || len(w.Result().Cookies()) != 0 {
				t.Fatal("an early commit delivered the MFA continuation", w.Code, w.Body.String())
			}
		})
	}
}

// A continuation sealed with TOTP and recovery codes is advertised with both,
// since each has an OAuth completion route.
func TestSigninTokenAdvertisesTOTPAndRecoveryCodes(t *testing.T) {
	c, callback, _, owner, r := signinTokenFixture(t)
	c.MFA = true
	challenge, _ := signinTokenMFAChallenge(t, c.Now(), callback.CallbackAllowlist[0], true)
	challenge.Methods = []string{"totp", "recovery-code"}
	owner.result = oauth.SigninCallbackResult{MFA: &challenge}
	w := serveSigninToken(t, c, r)
	var body struct{ ChallengeMethods []string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.ChallengeMethods) != 2 || body.ChallengeMethods[0] != "totp" || body.ChallengeMethods[1] != "recovery-code" || w.Header().Get("X-MFA-Token") == "" {
		t.Fatal("a TOTP and recovery-code continuation was not advertised", w.Code, w.Body.String())
	}
}
