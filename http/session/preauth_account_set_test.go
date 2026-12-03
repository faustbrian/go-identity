package sessionhttp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

func preAuthAccountSetConfig(t *testing.T) (sessionhttp.PreAuthConfig, *preAuthOwner, *preAuthExecutor) {
	t.Helper()
	c, _, _ := preAuthHTTPFixture(t)
	key, err := session.NewDigestKey(1, []byte(strings.Repeat("p", 32)))
	if err != nil {
		t.Fatal(err)
	}
	executor := &preAuthExecutor{}
	issuer, err := session.NewPreAuthIssuer(executor, session.PreAuthIssuerConfig{
		ActorID: "preauth-service", Action: "identity.password.signin", Origin: string(c.Origin),
		PolicyID: "password-policy", PolicyVersion: 1, Clock: clock(c.Now),
		MaximumDuration: time.Second, FlowTTL: 5 * time.Minute, LookupKey: key, TokenSize: 32, Cookie: c.Cookie,
	})
	if err != nil {
		t.Fatal(err)
	}
	owner := &preAuthOwner{issuer: issuer}
	c.Methods = []sessionhttp.PreAuthMethod{{Name: "password", Service: owner, Action: "identity.password.signin", PolicyID: "password-policy", PolicyVersion: 1}}
	return c, owner, executor
}

func TestPreAuthAccountSetOpensOnlyAbsentCustodyAndPreservesExistingCookie(t *testing.T) {
	for _, device := range []bool{false, true} {
		t.Run(map[bool]string{false: "flow and account set", true: "flow device and account set"}[device], func(t *testing.T) {
			c, owner, executor := preAuthAccountSetConfig(t)
			var devices *session.BrowserDeviceConfig
			if device {
				config := browserDeviceHTTPConfig(t)
				devices = &config
			}
			feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(c, devices, accountSetBootstrapKey(t), accountSetBrowserScope().Audience, nil)
			if err != nil {
				t.Fatal(err)
			}
			h, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHTTPRequest(`{"method":"password","remember":true}`))
			response := w.Result()
			defer response.Body.Close()
			cookies := response.Cookies()
			wantCookies := 2
			if device {
				wantCookies++
			}
			var out sessionhttp.PreAuthResponse
			if w.Code != 200 || len(cookies) != wantCookies || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Issued || out.CommitOutcome != "committed" || owner.prepares.Load() != 1 || executor.calls.Load() != 1 || owner.input.Remember.Choice() != session.PersistentSession {
				t.Fatal("fresh acknowledged password flow did not deliver original custody", w.Code)
			}
			seen := make(map[string]bool)
			existing := preAuthHTTPRequest(`{"method":"password"}`)
			for _, cookie := range cookies {
				if seen[cookie.Name] || cookie.Value == "" || strings.Contains(w.Body.String(), cookie.Value) {
					t.Fatal("cookie duplicated or credential escaped response custody")
				}
				seen[cookie.Name] = true
				switch cookie.Name {
				case accountSetCookieName:
					if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" || cookie.SameSite != http.SameSiteStrictMode || cookie.MaxAge != 0 || !cookie.Expires.IsZero() {
						t.Fatal("pending container cookie lost fixed host-only scope")
					}
					existing.AddCookie(cookie)
				case "__Host-identity_device":
					if !device {
						t.Fatal("unselected device custody emitted")
					}
					existing.AddCookie(cookie)
				case "__Host-identity_flow":
				default:
					t.Fatal("unexpected cookie emitted")
				}
			}
			if !seen[accountSetCookieName] || !seen["__Host-identity_flow"] || device && !seen["__Host-identity_device"] {
				t.Fatal("selected cookie custody missing")
			}
			original, present, err := accountSetBrowserCodec(t).Read(existing, accountSetBrowserScope())
			if err != nil || !present || original.ContainerID == "" {
				t.Fatal("delivered pending cookie could not be recovered structurally")
			}
			w = httptest.NewRecorder()
			h.ServeHTTP(w, existing)
			second := w.Result()
			defer second.Body.Close()
			if w.Code != 200 || len(second.Cookies()) != 1 || second.Cookies()[0].Name != "__Host-identity_flow" || owner.prepares.Load() != 2 || executor.calls.Load() != 2 {
				t.Fatal("existing container/device cookie was renewed, replaced or rejected", w.Code)
			}
		})
	}
}

func TestPreAuthAccountSetRejectsMalformedSelectedCustodyBeforePreparation(t *testing.T) {
	_, cookie := newAccountSetCookie(t)
	valid := cookie.Name + "=" + cookie.Value
	for _, lines := range [][]string{
		{cookie.Name + "=bad"},
		{cookie.Name + "="},
		{cookie.Name + "=" + cookie.Value[:66]},
		{cookie.Name + "=" + cookie.Value[:67] + strings.Repeat("A", 43)},
		{cookie.Name + `="` + cookie.Value + `"`},
		{valid + "; " + valid},
		{valid, valid},
	} {
		c, owner, executor := preAuthAccountSetConfig(t)
		feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(c, nil, accountSetBootstrapKey(t), accountSetBrowserScope().Audience, nil)
		if err != nil {
			t.Fatal(err)
		}
		h, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		r := preAuthHTTPRequest(`{"method":"password"}`)
		r.Header["Cookie"] = lines
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 400 || owner.prepares.Load() != 0 || executor.calls.Load() != 0 || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("malformed or duplicate selected container reached Prepare/Issue", w.Code)
		}
	}
}

func TestPreAuthAccountSetUnselectedMethodsAndLegacyIgnoreContainerCustody(t *testing.T) {
	for _, selected := range []bool{false, true} {
		bodies := []string{`{"method":"password"}`, `{}`, `{"method":"otp"}`}
		if selected {
			bodies = bodies[1:]
		}
		for _, body := range bodies {
			for _, raw := range []string{accountSetCookieName + "=bad", accountSetCookieName + "=bad; " + accountSetCookieName + "=bad"} {
				c, passwordOwner, passwordExecutor := preAuthAccountSetConfig(t)
				baseOwner := c.Service.(*preAuthOwner)
				c.Methods = append(c.Methods, sessionhttp.PreAuthMethod{Name: "otp", Service: c.Service, Action: c.Action, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion})
				var feature identityhttp.Feature
				var err error
				if selected {
					feature, err = sessionhttp.NewPreAuthFeatureWithAccountSet(c, nil, accountSetBootstrapKey(t), accountSetBrowserScope().Audience, nil)
				} else {
					feature, err = sessionhttp.NewPreAuthFeature(c)
				}
				if err != nil {
					t.Fatal(err)
				}
				h, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
				if err != nil {
					t.Fatal(err)
				}
				r := preAuthHTTPRequest(body)
				r.Header.Set("Cookie", raw)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				response := w.Result()
				cookies := response.Cookies()
				response.Body.Close()
				if w.Code != 200 || len(cookies) != 1 || cookies[0].Name != "__Host-identity_flow" {
					t.Fatal("unselected container profile parsed or emitted container custody", selected, w.Code)
				}
				if body == `{"method":"password"}` {
					if passwordOwner.prepares.Load() != 1 || passwordExecutor.calls.Load() != 1 || baseOwner.prepares.Load() != 0 {
						t.Fatal("legacy named password flow changed owner selection")
					}
				} else if baseOwner.prepares.Load() != 1 || passwordOwner.prepares.Load() != 0 || passwordExecutor.calls.Load() != 0 {
					t.Fatal("default/nonpassword method reached password owner")
				}
			}
		}
	}
}

func TestPreAuthAccountSetFailedOrUnacknowledgedFlowEmitsNoCookies(t *testing.T) {
	for _, mode := range []string{"unknown", "replay", "error", "cancel-after-commit", "invalid-result"} {
		t.Run(mode, func(t *testing.T) {
			c, owner, executor := preAuthAccountSetConfig(t)
			devices := browserDeviceHTTPConfig(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch mode {
			case "cancel-after-commit":
				owner.mutate = func(out session.PreAuthIssueResult) session.PreAuthIssueResult { cancel(); return out }
			case "invalid-result":
				owner.mutate = func(out session.PreAuthIssueResult) session.PreAuthIssueResult { out.Cookie.Secure = false; return out }
			default:
				executor.mode = mode
			}
			feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(c, &devices, accountSetBootstrapKey(t), accountSetBrowserScope().Audience, nil)
			if err != nil {
				t.Fatal(err)
			}
			h, _, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHTTPRequest(`{"method":"password"}`).WithContext(ctx))
			if w.Code != 503 || len(w.Header().Values("Set-Cookie")) != 0 || owner.prepares.Load() != 1 || executor.calls.Load() != 1 {
				t.Fatal("failed or unacknowledged flow delivered cookie custody", w.Code)
			}
		})
	}
}

func TestPreAuthAccountSetRequiresExactNamedPasswordIssuanceProfile(t *testing.T) {
	for _, invalid := range []string{"absent", "default-only", "name", "action", "purpose", "origin"} {
		t.Run(invalid, func(t *testing.T) {
			c, owner, executor := preAuthAccountSetConfig(t)
			switch invalid {
			case "absent":
				c.Methods = nil
			case "default-only":
				c.Service, c.Action, c.PolicyID, c.PolicyVersion = owner, c.Methods[0].Action, c.Methods[0].PolicyID, c.Methods[0].PolicyVersion
				c.Methods = nil
			case "name":
				c.Methods[0].Name = "other"
			case "action":
				c.Methods[0].Action = "identity.otp.signin"
			case "purpose":
				c.Methods[0].Purpose = session.PreAuthSessionTransfer
			case "origin":
				c.Methods[0].Origin = "https://foreign.example"
			}
			feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(c, nil, accountSetBootstrapKey(t), accountSetBrowserScope().Audience, nil)
			if err == nil || len(feature.Operations()) != 0 || owner.prepares.Load() != 0 || executor.calls.Load() != 0 {
				t.Fatal("account-set profile accepted nonpassword authority or performed owner IO")
			}
		})
	}
	c, owner, executor := preAuthAccountSetConfig(t)
	if feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(c, nil, session.DigestKey{}, accountSetBrowserScope().Audience, nil); err == nil || len(feature.Operations()) != 0 {
		t.Fatal("account-set profile accepted an unconfigured bootstrap key")
	}
	if feature, err := sessionhttp.NewPreAuthFeatureWithAccountSet(c, nil, accountSetBootstrapKey(t), "", nil); err == nil || len(feature.Operations()) != 0 {
		t.Fatal("account-set profile accepted an empty audience")
	}
	if owner.prepares.Load() != 0 || executor.calls.Load() != 0 {
		t.Fatal("invalid bootstrap composition performed owner IO")
	}
}

func TestPreAuthAccountSetOpenAPIDescribesOnlyExplicitSelection(t *testing.T) {
	for _, selected := range []bool{false, true} {
		c, _, _ := preAuthAccountSetConfig(t)
		var feature identityhttp.Feature
		var err error
		if selected {
			feature, err = sessionhttp.NewPreAuthFeatureWithAccountSet(c, nil, accountSetBootstrapKey(t), accountSetBrowserScope().Audience, nil)
		} else {
			feature, err = sessionhttp.NewPreAuthFeature(c)
		}
		if err != nil {
			t.Fatal(err)
		}
		_, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		var value any
		if json.Unmarshal(document.JSON(), &value) != nil {
			t.Fatal("invalid preauth document")
		}
		for _, key := range []string{"paths", "/v1/session/preauth-issue", "post", "responses", "200", "headers", "Set-Cookie", "description"} {
			object, ok := value.(map[string]any)
			if !ok || object[key] == nil {
				t.Fatal("preauth Set-Cookie description missing")
			}
			value = object[key]
		}
		description, ok := value.(string)
		if !ok || strings.Contains(description, accountSetCookieName) != selected {
			t.Fatal("preauth Set-Cookie description misstates selected account-set transport")
		}
	}
}
