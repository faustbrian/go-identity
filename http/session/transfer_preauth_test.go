package sessionhttp_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

func transferTargetPreAuthHTTPMethod(t *testing.T, c sessionhttp.PreAuthConfig) (sessionhttp.PreAuthMethod, *preAuthOwner, *preAuthExecutor) {
	t.Helper()
	key, err := session.NewDigestKey(1, bytes.Repeat([]byte{58}, 32))
	if err != nil {
		t.Fatal(err)
	}
	executor := &preAuthExecutor{}
	issuer, err := session.NewPreAuthIssuer(executor, session.PreAuthIssuerConfig{ActorID: "preauth-service", Purpose: session.PreAuthSessionTransfer, Action: session.SessionTransferConsumeAction, Origin: string(c.Origin), PolicyID: "transfer-target", PolicyVersion: 1, Clock: clock(c.Now), MaximumDuration: time.Second, FlowTTL: 5 * time.Minute, LookupKey: key, TokenSize: 32, Cookie: c.Cookie})
	if err != nil {
		t.Fatal(err)
	}
	owner := &preAuthOwner{issuer: issuer}
	return sessionhttp.PreAuthMethod{Name: "transfer-target", Service: owner, Purpose: session.PreAuthSessionTransfer, Action: session.SessionTransferConsumeAction, PolicyID: "transfer-target", PolicyVersion: 1}, owner, executor
}

func transferTargetPreAuthHTTPFixture(t *testing.T, base bool) (sessionhttp.PreAuthConfig, *preAuthOwner, *preAuthExecutor) {
	t.Helper()
	c, _, _ := preAuthHTTPFixture(t)
	method, owner, executor := transferTargetPreAuthHTTPMethod(t, c)
	if base {
		c.Purpose, c.Service, c.Action, c.CallbackURL, c.PolicyID, c.PolicyVersion = method.Purpose, owner, method.Action, method.CallbackURL, method.PolicyID, method.PolicyVersion
		c.Lifetime = session.LifetimeConfig{}
	} else {
		c.Methods = []sessionhttp.PreAuthMethod{method}
	}
	return c, owner, executor
}

func TestPreAuthHTTPTransferTargetIssuesOnlyOriginalFlow(t *testing.T) {
	for _, base := range []bool{false, true} {
		c, owner, executor := transferTargetPreAuthHTTPFixture(t, base)
		h, err := sessionhttp.NewPreAuthHandler(c)
		if err != nil {
			t.Fatal("transfer target is not selectable", base, err)
		}
		body := `{"method":"transfer-target"}`
		if base {
			body = `{}`
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, preAuthHTTPRequest(body))
		var out sessionhttp.PreAuthResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Issued || out.CommandID == "" || out.FlowID == "" || out.CommitOutcome != "committed" || out.ExpiresAt.Sub(out.IssuedAt) != 5*time.Minute {
			t.Fatal("original transfer target was not issued", base, w.Code)
		}
		if owner.prepares.Load() != 1 || executor.calls.Load() != 1 || owner.input.Remember != (session.RememberPolicy{}) || owner.input.IdentifierBinding != ([32]byte{}) {
			t.Fatal("transfer target acquired login inputs", base)
		}
		record, err := executor.last.Record.Bindings()
		if err != nil {
			t.Fatal(err)
		}
		intent := record.Binding.Intent
		if intent.Purpose != session.PreAuthSessionTransfer || intent.Action != session.SessionTransferConsumeAction || intent.Origin != string(c.Origin) || intent.CallbackURL != "" || intent.Remember != (session.RememberPolicy{}) || intent.IdentifierBinding != ([32]byte{}) || intent.PolicyID != "transfer-target" || intent.PolicyVersion != 1 || record.Binding.ID != out.FlowID {
			t.Fatal("HTTP changed the original transfer target intent", base)
		}
		cookies := w.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != "__Host-identity_flow" || cookies[0].Value == "" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Domain != "" || cookies[0].Path != "/" || cookies[0].MaxAge != 300 || cookies[0].SameSite != http.SameSiteLaxMode || !cookies[0].Expires.Equal(out.ExpiresAt) {
			t.Fatal("transfer target cookie lost its original host-only custody", base)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || strings.Contains(w.Body.String(), cookies[0].Value) {
			t.Fatal("transfer target credential escaped cookie custody", base)
		}
	}
}

func TestPreAuthHTTPTransferTargetRejectsLoginInputsBeforeIssuance(t *testing.T) {
	for _, base := range []bool{false, true} {
		for _, member := range []string{`"remember":false`, `"remember":true`, `"remember":null`, `"identifier":"target@example.test"`, `"identifier":null`, `"callbackURL":"https://tenant.example/after"`, `"purpose":1`, `"action":"identity.password.signin"`} {
			c, owner, executor := transferTargetPreAuthHTTPFixture(t, base)
			h, err := sessionhttp.NewPreAuthHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			body := `{` + member + `}`
			if !base {
				body = `{"method":"transfer-target",` + member + `}`
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHTTPRequest(body))
			if w.Code != http.StatusBadRequest || owner.prepares.Load() != 0 || executor.calls.Load() != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatal("transfer target accepted caller-controlled login or redirect input", base, member, w.Code)
			}
		}
	}
}

func TestPreAuthHTTPTransferTargetRequiresExactOrigin(t *testing.T) {
	for _, base := range []bool{false, true} {
		for _, origin := range []string{"", "https://different.example"} {
			c, owner, executor := transferTargetPreAuthHTTPFixture(t, base)
			h, err := sessionhttp.NewPreAuthHandler(c)
			if err != nil {
				t.Fatal(err)
			}
			body := `{"method":"transfer-target"}`
			if base {
				body = `{}`
			}
			r := preAuthHTTPRequest(body)
			r.Header.Del("Origin")
			if origin != "" {
				r.Header.Set("Origin", origin)
			}
			r.Header.Set("Referer", "https://tenant.example/")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusForbidden || owner.prepares.Load() != 0 || executor.calls.Load() != 0 || len(w.Result().Cookies()) != 0 {
				t.Fatal("transfer target bypassed exact Origin admission", base, origin, w.Code)
			}
		}
	}
}

func TestPreAuthHTTPTransferTargetOnDistinctHost(t *testing.T) {
	c, _, _ := preAuthHTTPFixture(t)
	target := c
	target.Origin = "https://transfer-target.example"
	c.Network.TenantHosts = append(c.Network.TenantHosts, identityhttp.TenantHost{Host: "transfer-target.example", TenantID: "tenant-a"})
	method, owner, executor := transferTargetPreAuthHTTPMethod(t, target)
	method.Origin = target.Origin
	c.Methods = []sessionhttp.PreAuthMethod{method}
	h, err := sessionhttp.NewPreAuthHandler(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		host, origin, body string
		want               int
	}{
		{"transfer-target.example", string(target.Origin), `{"method":"transfer-target"}`, 200},
		{"tenant.example", string(c.Origin), `{"method":"transfer-target"}`, 403},
		{"transfer-target.example", string(target.Origin), `{}`, 403},
		{"transfer-target.example", string(c.Origin), `{"method":"transfer-target"}`, 403},
	} {
		r := preAuthHTTPRequest(tc.body)
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || tc.want != 200 && len(w.Result().Cookies()) != 0 {
			t.Fatal("target profile did not stay on its host", tc.want, w.Code)
		}
	}
	if owner.prepares.Load() != 1 || executor.calls.Load() != 1 {
		t.Fatal("wrong host, origin or purpose reached native issuance")
	}
}

func TestPreAuthHTTPTransferTargetDisabledSelectionIsNotAdvertised(t *testing.T) {
	c, owner, executor := preAuthHTTPFixture(t)
	feature, err := sessionhttp.NewPreAuthFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	h, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, preAuthHTTPRequest(`{"method":"transfer-target"}`))
	if w.Code != http.StatusBadRequest || owner.prepares.Load() != 0 || executor.calls.Load() != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("unconfigured transfer target reached issuance", w.Code)
	}
	var wire map[string]any
	if json.Unmarshal(document.JSON(), &wire) != nil {
		t.Fatal("invalid pre-auth wire document")
	}
	schema := wire["paths"].(map[string]any)["/v1/session/preauth-issue"].(map[string]any)["post"].(map[string]any)["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	if _, exists := schema["properties"].(map[string]any)["method"]; exists {
		t.Fatal("unconfigured transfer target selection was advertised")
	}
}

func TestPreAuthHTTPTransferTargetKeepsMixedLoginRememberPolicy(t *testing.T) {
	for _, transferBase := range []bool{false, true} {
		for _, tc := range []struct {
			member string
			choice session.RememberChoice
		}{{"", session.BrowserSession}, {`"remember":false`, session.BrowserSession}, {`"remember":true`, session.PersistentSession}} {
			c, login, loginExecutor := preAuthHTTPFixture(t)
			method, transfer, transferExecutor := transferTargetPreAuthHTTPMethod(t, c)
			body := `{` + tc.member + `}`
			if transferBase {
				c.Methods = []sessionhttp.PreAuthMethod{{Name: "login", Service: c.Service, Purpose: c.Purpose, Action: c.Action, PolicyID: c.PolicyID, PolicyVersion: c.PolicyVersion}}
				c.Purpose, c.Service, c.Action, c.CallbackURL, c.PolicyID, c.PolicyVersion = method.Purpose, method.Service, method.Action, method.CallbackURL, method.PolicyID, method.PolicyVersion
				body = `{"method":"login"`
				if tc.member != "" {
					body += `,` + tc.member
				}
				body += `}`
			} else {
				c.Methods = []sessionhttp.PreAuthMethod{method}
			}
			h, err := sessionhttp.NewPreAuthHandler(c)
			if err != nil {
				t.Fatal("mixed transfer/login composition failed", transferBase, err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHTTPRequest(body))
			if w.Code != http.StatusOK || login.prepares.Load() != 1 || loginExecutor.calls.Load() != 1 || transfer.prepares.Load() != 0 || transferExecutor.calls.Load() != 0 || login.input.Remember.Choice() != tc.choice || len(w.Result().Cookies()) != 1 {
				t.Fatal("transfer selection changed ordinary login behavior", transferBase, w.Code)
			}
			record, err := loginExecutor.last.Record.Bindings()
			if err != nil || record.Binding.Intent.Purpose != session.PreAuthSessionIssuance || record.Binding.Intent.Action != "otp-signin" || record.Binding.Intent.Remember.Choice() != tc.choice {
				t.Fatal("ordinary login lost its exact issuance intent", transferBase, err)
			}
		}
	}
}

func TestPreAuthHTTPTransferTargetSchemaMatchesRuntime(t *testing.T) {
	for _, composition := range []string{"transfer-only", "login-base", "transfer-base"} {
		c, _, _ := transferTargetPreAuthHTTPFixture(t, composition != "login-base")
		if composition == "transfer-base" {
			login, _, _ := preAuthHTTPFixture(t)
			c.Lifetime = login.Lifetime
			c.Methods = []sessionhttp.PreAuthMethod{{Name: "login", Service: login.Service, Purpose: login.Purpose, Action: login.Action, PolicyID: login.PolicyID, PolicyVersion: login.PolicyVersion}}
		}
		feature, err := sessionhttp.NewPreAuthFeature(c)
		if err != nil {
			t.Fatal(composition, err)
		}
		h, document, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(document.JSON()), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		node := parsed.Raw()
		for _, key := range []string{"paths", "/v1/session/preauth-issue", "post", "requestBody", "content", "application/json", "schema"} {
			var ok bool
			node, ok = node.Lookup(key)
			if !ok {
				t.Fatal("transfer target request schema missing")
			}
		}
		for _, tc := range []struct {
			body    string
			allowed bool
		}{
			{`{}`, true},
			{`{"remember":false}`, composition == "login-base"},
			{`{"remember":true}`, composition == "login-base"},
			{`{"remember":null}`, false},
			{`{"method":"transfer-target"}`, composition == "login-base"},
			{`{"method":"transfer-target","remember":false}`, false},
			{`{"method":"transfer-target","identifier":"target@example.test"}`, false},
			{`{"identifier":"target@example.test"}`, false},
			{`{"method":"login","remember":true}`, composition == "transfer-base"},
			{`{"method":"login","remember":false}`, composition == "transfer-base"},
			{`{"method":"unknown"}`, false},
			{`{"callbackURL":"https://tenant.example/after"}`, false},
		} {
			input, err := parse.JSON(t.Context(), strings.NewReader(tc.body), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(t.Context(), parsed, node, input, validate.InstanceOptions{Direction: validate.DirectionRequest})
			if err != nil || report.Valid() != tc.allowed {
				t.Fatal("transfer target wire has the wrong conditional restrictions", composition, tc.body, tc.allowed, err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, preAuthHTTPRequest(tc.body))
			wantStatus := http.StatusBadRequest
			if tc.allowed {
				wantStatus = http.StatusOK
			}
			if w.Code != wantStatus || !tc.allowed && len(w.Result().Cookies()) != 0 {
				t.Fatal("transfer target wire differs from runtime", composition, tc.body, w.Code, wantStatus)
			}
		}
	}
}
