package passwordhttp_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
)

// Reuse the native-workflow boundary and actual request/admission fixture from
// signin_test.go. This test proves HTTP custody, not password comparison or SQL.
func signinLastLoginMethodCodec(t *testing.T) *session.LastLoginMethodCookieCodec {
	t.Helper()
	key, err := session.NewLastLoginMethodKey(1, []byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	cookie, err := session.NewCookiePolicy(session.CookieConfig{Name: "__Host-identity_last_method", SameSite: http.SameSiteLaxMode})
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewLastLoginMethodCookieCodec(session.LastLoginMethodCookieConfig{
		Namespace: "identity.signin.test", NoticeVersion: "login-hint.en.1",
		Keys: []session.LastLoginMethodKey{key}, ActiveVersion: 1,
		Methods: []session.LoginMethodID{"password"}, Cookie: cookie,
	})
	if err != nil {
		t.Fatal(err)
	}
	return codec
}

func TestSigninLastLoginMethodOnlyAddsSelectedHintToOriginalDelivery(t *testing.T) {
	for _, selected := range []bool{false, true} {
		name := "unselected"
		if selected {
			name = "selected"
		}
		t.Run(name, func(t *testing.T) {
			f, c, work, device := newSignin(t)
			signinIssuance(t, f, c, work)
			original := work.result
			spec, err := original.Issuance.Session.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			codec := signinLastLoginMethodCodec(t)
			if selected {
				c.LastLoginMethod = codec
			}
			out := serveSignin(t, c, signinRequest(f, device))
			cookies := out.Result().Cookies()
			wantCookies := 1
			if selected {
				wantCookies = 2
			}
			var body passwordhttp.SigninResponse
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &body) != nil || !body.SignedIn || body.CommitOutcome != "committed" || body.SessionID != original.SessionID || len(cookies) != wantCookies {
				t.Fatalf("selected hint changed original signin: status=%d cookies=%d", out.Code, len(cookies))
			}
			byName := make(map[string]*http.Cookie, len(cookies))
			for _, cookie := range cookies {
				if byName[cookie.Name] != nil {
					t.Fatal("signin emitted duplicate cookie scope")
				}
				byName[cookie.Name] = cookie
			}
			delivered := byName["__Host-identity_session"]
			if delivered == nil {
				t.Fatal("original session cookie missing")
			}
			attributes := *delivered
			attributes.Value = ""
			if attributes.String() != original.Issuance.Cookie.String() {
				t.Fatal("hint selection changed original session cookie attributes")
			}
			token, err := session.ParseToken(delivered.Value)
			if err != nil {
				t.Fatal("session cookie no longer carries a valid token")
			}
			key, err := session.NewDigestKey(1, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			digest, err := token.Digest(key, string(spec.TenantID))
			if err != nil || digest != spec.Lookup {
				t.Fatal("hint selection replaced the original session bearer")
			}
			csrf, err := session.ParseCSRFToken(out.Header().Get("X-CSRF-Token"))
			if err != nil {
				t.Fatal("original synchronizer missing")
			}
			csrfKey, err := session.NewCSRFKey(1, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			if original.Issuance.Session.CSRFState().Check(session.CSRFBinding{TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: spec.Version}, csrf, csrfKey) != nil {
				t.Fatal("hint selection replaced the original session-bound synchronizer")
			}
			if selected {
				hint := byName["__Host-identity_last_method"]
				if hint == nil || !hint.Secure || !hint.HttpOnly || hint.Domain != "" || hint.Path != "/" || hint.SameSite != http.SameSiteLaxMode || hint.MaxAge != 90*24*60*60 || !hint.Expires.Equal(c.Now().Truncate(time.Second).Add(90*24*time.Hour)) {
					t.Fatal("selected hint lost its host-only notice/retention profile")
				}
				method, err := codec.Read(t.Context(), c.Now(), spec.TenantID, string(c.Origin), hint.Value)
				if err != nil || method != "password" {
					t.Fatal("actual Set-Cookie did not contain the successful configured method", err)
				}
				if strings.Contains(out.Body.String(), hint.Value) {
					t.Fatal("hint cookie was duplicated into signin JSON")
				}
			}
			if work.reads != 1 || work.calls != 1 || f.rate.calls != 2 || work.last.Password.Len() != 0 {
				t.Fatal("hint selection changed original admission, native execution or password cleanup")
			}
			if out.Header().Get("Cache-Control") != "no-store" || out.Header().Get("X-MFA-Token") != "" {
				t.Fatal("successful hint changed transport classification")
			}
		})
	}
}

func TestSigninLastLoginMethodNeverRecordsNonSuccess(t *testing.T) {
	for _, mode := range []string{"failed-password", "committed-error", "unknown", "replayed-history", "cancelled", "rate-outage", "invalid-origin"} {
		t.Run(mode, func(t *testing.T) {
			f, c, work, device := newSignin(t)
			c.LastLoginMethod = signinLastLoginMethodCodec(t)
			request := signinRequest(f, device)
			wantStatus := http.StatusServiceUnavailable
			switch mode {
			case "failed-password":
				wantStatus = http.StatusForbidden
			case "committed-error":
				signinIssuance(t, f, c, work)
				work.err = errors.New("synthetic native failure")
			case "unknown":
				work.result.Issuance.CommitOutcome = identity.CommitOutcomeUnknown
			case "replayed-history":
				signinIssuance(t, f, c, work)
				work.result.Issuance.Replayed = true
				work.result.Issuance.Token = session.Token{}
				work.result.Issuance.Cookie = http.Cookie{}
				work.result.CSRFToken = session.CSRFToken{}
			case "cancelled":
				signinIssuance(t, f, c, work)
				ctx, cancel := context.WithCancel(request.Context())
				defer cancel()
				request = request.WithContext(ctx)
				work.cancel = cancel
			case "rate-outage":
				f.rate.fail = true
			case "invalid-origin":
				request.Header.Set("Origin", "https://other.example")
				wantStatus = http.StatusForbidden
			}
			out := serveSignin(t, c, request)
			if out.Code != wantStatus || len(out.Header().Values("Set-Cookie")) != 0 || out.Header().Get("X-CSRF-Token") != "" {
				t.Fatalf("non-success wrote signin state: status=%d cookies=%d", out.Code, len(out.Header().Values("Set-Cookie")))
			}
		})
	}
}

func TestSigninLastLoginMethodNeverRecordsPartialMFA(t *testing.T) {
	f, c, work, device := newSignin(t)
	c.LastLoginMethod = signinLastLoginMethodCodec(t)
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
	out := serveSignin(t, c, signinRequest(f, device))
	var body passwordhttp.SigninResponse
	if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &body) != nil || body.SignedIn || !body.ChallengeRequired || out.Header().Get("X-MFA-Token") != wire {
		t.Fatal("hint selection changed the original successful partial-auth challenge")
	}
	if len(out.Header().Values("Set-Cookie")) != 0 || out.Header().Get("X-CSRF-Token") != "" || work.calls != 1 || f.rate.calls != 2 {
		t.Fatal("partial authentication acquired a last-method/session cookie or changed admission")
	}
}
