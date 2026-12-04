package passwordhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

func signinCSRFCookiePolicy(t *testing.T, name string, sameSite http.SameSite) session.CSRFCookiePolicy {
	t.Helper()
	policy, err := session.NewCSRFCookiePolicy(session.CookieConfig{Name: name, SameSite: sameSite})
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func signinCSRFCookieDocument(t *testing.T, c passwordhttp.SigninConfig, policy session.CSRFCookiePolicy) (http.Handler, []byte) {
	t.Helper()
	feature, err := passwordhttp.NewFeatureWithSigninCSRFCookie(passwordhttp.FeatureConfig{Signin: &c}, policy)
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Signin", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	return handler, document.JSON()
}

func TestSigninCSRFCookieDeliversOriginalProofAndRememberLifetime(t *testing.T) {
	for _, tc := range []struct {
		name     string
		remember string
		choice   session.RememberChoice
		sameSite http.SameSite
		hint     bool
	}{
		{"default-browser", "", session.BrowserSession, http.SameSiteLaxMode, false},
		{"explicit-browser", `,"remember":false`, session.BrowserSession, http.SameSiteStrictMode, false},
		{"persistent-with-hint", `,"remember":true`, session.PersistentSession, http.SameSiteStrictMode, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, c, work, device := newSignin(t)
			if tc.hint {
				c.LastLoginMethod = signinLastLoginMethodCodec(t)
			}
			spec, err := f.reader.observation.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			spec.Remember, err = session.ResolveRememberPolicy(tc.choice, c.Lifetime)
			if err != nil {
				t.Fatal(err)
			}
			f.reader.observation.Session, err = session.NewSession(spec)
			if err != nil {
				t.Fatal(err)
			}
			signinIssuance(t, f, c, work)
			original := work.result
			proof, err := original.CSRFToken.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			work.result.CSRFToken, err = session.ParseCSRFToken(proof)
			if err != nil {
				t.Fatal(err)
			}
			bearer, err := original.Issuance.Token.Reveal()
			if err != nil {
				t.Fatal(err)
			}
			work.result.Issuance.Token, err = session.ParseToken(bearer)
			if err != nil {
				t.Fatal(err)
			}
			policy := signinCSRFCookiePolicy(t, "__Host-identity_csrf", tc.sameSite)
			handler, document := signinCSRFCookieDocument(t, c, policy)
			request := signinRequest(f, device)
			if tc.remember != "" {
				body, err := io.ReadAll(request.Body)
				if err != nil {
					t.Fatal(err)
				}
				body = append(body[:len(body)-1], []byte(tc.remember+"}")...)
				request.Body = io.NopCloser(strings.NewReader(string(body)))
				request.ContentLength = int64(len(body))
			}
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			response := out.Result()
			defer response.Body.Close()
			cookies := response.Cookies()
			wantCookies := 2
			if tc.hint {
				wantCookies++
			}
			var body passwordhttp.SigninResponse
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &body) != nil || !body.SignedIn || body.SessionID != original.SessionID || len(cookies) != wantCookies {
				t.Fatalf("selected CSRF delivery changed signin: status=%d cookies=%d", out.Code, len(cookies))
			}
			byName := make(map[string]*http.Cookie)
			for _, cookie := range cookies {
				if byName[cookie.Name] != nil {
					t.Fatal("signin emitted duplicate cookie scope")
				}
				byName[cookie.Name] = cookie
			}
			csrf := byName["__Host-identity_csrf"]
			authentication := byName["__Host-identity_session"]
			if csrf == nil || authentication == nil || csrf.Value != proof || out.Header().Get("X-CSRF-Token") != proof || authentication.Value != bearer || csrf.Value == authentication.Value {
				t.Fatal("readable cookie did not carry exactly the original synchronizer")
			}
			attributes, err := policy.Attributes(spec.Remember, c.Now(), spec.IssuedAt.Add(spec.Remember.AbsoluteTTL()))
			if err != nil {
				t.Fatal(err)
			}
			attributes.Value = proof
			if csrf.String() != attributes.String() || !csrf.Secure || csrf.HttpOnly || csrf.Domain != "" || csrf.Path != "/" || csrf.SameSite != tc.sameSite || csrf.Partitioned || csrf.MaxAge != authentication.MaxAge || !csrf.Expires.Equal(authentication.Expires) {
				t.Fatal("readable cookie changed selected scope or original session lifetime")
			}
			remaining := spec.IssuedAt.Add(c.Lifetime.AbsoluteTTL).Sub(c.Now())
			if tc.choice == session.PersistentSession && (csrf.MaxAge != int(remaining/time.Second) || !csrf.Expires.Equal(spec.IssuedAt.Add(c.Lifetime.AbsoluteTTL))) {
				t.Fatal("persistent synchronizer did not retain the exact original expiry")
			}
			if !authentication.HttpOnly || strings.Contains(out.Body.String(), proof) || strings.Contains(out.Body.String(), authentication.Value) || work.calls != 1 || work.reads != 1 || f.rate.calls != 2 || work.last.Password.Len() != 0 {
				t.Fatal("selected synchronizer changed credential custody, admission or cleanup")
			}
			if !strings.Contains(string(document), "__Host-identity_csrf") || !strings.Contains(string(document), "X-CSRF-Token") {
				t.Fatal("selected OpenAPI does not describe the readable synchronizer header")
			}
		})
	}
}

func TestSigninCSRFCookieIsExcludedFromLegacyConstructors(t *testing.T) {
	for _, selectedFeature := range []bool{false, true} {
		f, c, work, device := newSignin(t)
		signinIssuance(t, f, c, work)
		var handler http.Handler
		if selectedFeature {
			handler, _ = signinLocalizedDocument(t, c, nil)
		} else {
			var err error
			handler, err = passwordhttp.NewSigninHandler(c)
			if err != nil {
				t.Fatal(err)
			}
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, signinRequest(f, device))
		cookies := out.Result().Cookies()
		if out.Code != http.StatusOK || len(cookies) != 1 || !cookies[0].HttpOnly || out.Header().Get("X-CSRF-Token") == "" {
			t.Fatal("legacy signin response changed")
		}
	}
}

func TestSigninCSRFCookieRejectsMissingSigninAndCookieCollisions(t *testing.T) {
	for _, name := range []string{"missing-signin", "unconfigured", "__Host-identity_flow", "__Host-identity_device", "__Host-identity_session", "__Host-identity_last_method"} {
		t.Run(name, func(t *testing.T) {
			_, c, _, _ := newSignin(t)
			c.LastLoginMethod = signinLastLoginMethodCodec(t)
			config := passwordhttp.FeatureConfig{Signin: &c}
			policy := signinCSRFCookiePolicy(t, "__Host-identity_csrf", http.SameSiteLaxMode)
			switch name {
			case "missing-signin":
				config.Signin = nil
			case "unconfigured":
				policy = session.CSRFCookiePolicy{}
			default:
				policy = signinCSRFCookiePolicy(t, name, http.SameSiteLaxMode)
			}
			if _, err := passwordhttp.NewFeatureWithSigninCSRFCookie(config, policy); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("invalid synchronizer cookie selection was accepted", err)
			}
		})
	}
}

func TestSigninCSRFCookieNeverDeliversOnOrdinaryDenial(t *testing.T) {
	f, c, work, device := newSignin(t)
	handler, _ := signinCSRFCookieDocument(t, c, signinCSRFCookiePolicy(t, "__Host-identity_csrf", http.SameSiteLaxMode))
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, signinRequest(f, device))
	if out.Code != http.StatusForbidden || len(out.Header().Values("Set-Cookie")) != 0 || out.Header().Get("X-CSRF-Token") != "" || work.calls != 1 || work.last.Password.Len() != 0 {
		t.Fatal("ordinary rejected signin delivered browser custody or skipped cleanup")
	}
}

func TestSigninCSRFCookieDoesNotOverwriteSelectedSiblingSessionCookie(t *testing.T) {
	for _, operation := range []string{"change", "verification"} {
		t.Run(operation, func(t *testing.T) {
			_, signin, _, _ := newSignin(t)
			config := passwordhttp.FeatureConfig{Signin: &signin}
			sibling, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-other_session", SameSite: http.SameSiteLaxMode})
			if err != nil {
				t.Fatal(err)
			}
			if operation == "change" {
				f := newChange(t, session.CredentialCookie)
				f.config.Cookie = sibling
				config.Change = &f.config
			} else {
				_, verification, _, _, _ := newCookieVerification(t)
				verification.Cookie = sibling
				config.CookieVerification = &verification
			}
			ordinary := signinCSRFCookiePolicy(t, "__Host-identity_csrf", http.SameSiteLaxMode)
			if _, err := passwordhttp.NewFeatureWithSigninCSRFCookie(config, ordinary); err != nil {
				t.Fatal("valid sibling composition was rejected", err)
			}
			collision := signinCSRFCookiePolicy(t, "__Host-other_session", http.SameSiteLaxMode)
			if _, err := passwordhttp.NewFeatureWithSigninCSRFCookie(config, collision); !errors.Is(err, identityhttp.ErrInvalidInput) {
				t.Fatal("readable synchronizer could overwrite a selected sibling session cookie", err)
			}
		})
	}
}

func TestSigninCSRFCookieNeverDeliversOnErrorReplayOrCancellation(t *testing.T) {
	for _, mode := range []string{"committed-error", "replayed-history", "cancelled", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			f, c, work, device := newSignin(t)
			signinIssuance(t, f, c, work)
			request := signinRequest(f, device)
			switch mode {
			case "committed-error":
				work.err = errors.New("synthetic native failure")
			case "replayed-history":
				work.result.Issuance.Replayed = true
				work.result.Issuance.Token = session.Token{}
				work.result.Issuance.Cookie = http.Cookie{}
				work.result.CSRFToken = session.CSRFToken{}
			case "cancelled":
				ctx, cancel := context.WithCancel(request.Context())
				defer cancel()
				request = request.WithContext(ctx)
				work.cancel = cancel
			case "unknown":
				work.result.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
				work.result.Issuance.Token = session.Token{}
				work.result.Issuance.Cookie = http.Cookie{}
				work.result.CSRFToken = session.CSRFToken{}
			}
			handler, _ := signinCSRFCookieDocument(t, c, signinCSRFCookiePolicy(t, "__Host-identity_csrf", http.SameSiteLaxMode))
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, request)
			if out.Code != http.StatusServiceUnavailable || len(out.Header().Values("Set-Cookie")) != 0 || out.Header().Get("X-CSRF-Token") != "" || work.calls != 1 || work.last.Password.Len() != 0 {
				t.Fatal("non-deliverable authentication wrote browser custody or skipped cleanup", out.Code)
			}
		})
	}
}

func TestSigninCSRFCookieNeverDeliversOnMFAChallenge(t *testing.T) {
	f, c, work, device := newSignin(t)
	c.MFAContinuation = true
	now := c.Now()
	signer, err := capability.NewHMACSHA256Signer("test", []byte(strings.Repeat("x", 32)))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := capability.Issue(t.Context(), capability.Payload{Version: 1, ID: "AwMDAwMDAwMDAwMDAwMDAw", Issuer: "https://issuer.test", Tenant: "tenant-a", Subject: "user-a", Audiences: []string{c.Audience}, Resource: "identity.mfa/user-a", Operation: "identity.mfa.complete", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(time.Minute), MaxUses: 1}, signer, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := capability.ParseProof(wire, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	work.result.State = auth.SignInStateChallengeRequired
	work.result.Issuance.CommitOutcome = identity.CommitOutcomeCommitted
	work.result.Challenge = password.MFAChallengeResult{ID: "AwMDAwMDAwMDAwMDAwMDAw", Proof: proof, Method: "totp", ExpiresAt: now.Add(time.Minute)}
	handler, _ := signinCSRFCookieDocument(t, c, signinCSRFCookiePolicy(t, "__Host-identity_csrf", http.SameSiteLaxMode))
	out := httptest.NewRecorder()
	handler.ServeHTTP(out, signinRequest(f, device))
	var body passwordhttp.SigninResponse
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &body) != nil || body.SignedIn || !body.ChallengeRequired || out.Header().Get("X-MFA-Token") != wire {
		t.Fatal("synchronizer selection changed the original challenge")
	}
	if len(out.Header().Values("Set-Cookie")) != 0 || out.Header().Get("X-CSRF-Token") != "" || work.calls != 1 || work.last.Password.Len() != 0 {
		t.Fatal("challenge-only authentication acquired browser session custody")
	}
}
