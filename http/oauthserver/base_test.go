package oauthserverhttp

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauthserverbase "github.com/faustbrian/go-identity/http/oauthserver/base"
	oauth "github.com/faustbrian/go-oauth-server"
)

func baseConfig(c FeatureConfig) oauthserverbase.FeatureConfig {
	return oauthserverbase.FeatureConfig{Service: c.Service, Token: c.Token, Introspect: c.Introspect, Revoke: c.Revoke,
		Network: c.Network, Rate: oauthserverbase.RateConfig(c.Rate), Now: c.Now, MaximumDuration: c.MaximumDuration}
}

func baseTokenOperation(t *testing.T, f identityhttp.Feature) identityhttp.OperationDescriptor {
	t.Helper()
	for _, op := range f.Operations() {
		if op.Record.OperationID == "identity.oauth-server.token" {
			return op
		}
	}
	t.Fatal("selected token operation missing")
	return identityhttp.OperationDescriptor{}
}

func TestBaseFeatureUsesOrdinaryNativeOperationsAndWire(t *testing.T) {
	for _, action := range []string{"token", "introspect", "revoke"} {
		t.Run(action, func(t *testing.T) {
			c, store, basic := featureFixture(t)
			c.Token, c.Introspect, c.Revoke = action == "token", action == "introspect", action == "revoke"
			base, err := oauthserverbase.NewFeature(t.Context(), baseConfig(c))
			if err != nil {
				t.Fatal(err)
			}
			facade, err := NewFeature(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			ops := base.Operations()
			if len(ops) != 1 || ops[0].Record.OperationID != "identity.oauth-server."+action || !bytes.Equal(ops[0].Wire.Definition, facade.Operations()[0].Wire.Definition) {
				t.Fatal("ordinary route selection or wire projection differs between entry points")
			}
			form := "token=" + strings.Repeat("A", 43)
			if action == "token" {
				form = "grant_type=client_credentials&scope=identity%3Aread"
			}
			w := httptest.NewRecorder()
			ops[0].Handler.ServeHTTP(w, wireRequest(action, form, basic))
			if w.Code != http.StatusOK || store.calls != 1 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
				t.Fatal("base entry point changed native operation or no-store policy", w.Code)
			}
			switch action {
			case "token":
				var token map[string]any
				if json.Unmarshal(w.Body.Bytes(), &token) != nil || len(token) != 4 || token["token_type"] != "Bearer" || token["expires_in"] != float64(30) || token["scope"] != "identity:read" {
					t.Fatal("base did not retain access-only workload response")
				}
			case "introspect":
				if strings.TrimSpace(w.Body.String()) != `{"active":false}` {
					t.Fatal("base disclosed inactive token metadata")
				}
			case "revoke":
				if w.Body.Len() != 0 {
					t.Fatal("base changed empty native revocation success")
				}
			}
		})
	}
}

func TestBaseWorkloadExchangeRequiresExplicitConstructorAndNativePolicy(t *testing.T) {
	withoutPolicy, _, _ := featureFixture(t)
	if _, err := oauthserverbase.NewFeatureWithWorkloadExchange(t.Context(), baseConfig(withoutPolicy)); err == nil {
		t.Fatal("base selected exchange without native policy")
	}
	c, store, basic := featureFixture(t, func(c *oauth.Config) {
		c.WorkloadExchange = &oauth.WorkloadExchangePolicy{ClockUncertainty: time.Second}
	})
	disabled := baseConfig(c)
	disabled.Token = false
	if _, err := oauthserverbase.NewFeatureWithWorkloadExchange(t.Context(), disabled); err == nil {
		t.Fatal("base implicitly enabled an unselected token route")
	}
	ordinary, err := oauthserverbase.NewFeature(t.Context(), baseConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	selected, err := oauthserverbase.NewFeatureWithWorkloadExchange(t.Context(), baseConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	exchange := url.Values{"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {strings.Repeat("A", 43)},
		"subject_token_type": {oauth.AccessTokenType}, "resource": {"https://resource.example"}, "scope": {"identity:read"}}.Encode()
	for _, tc := range []struct{ name, form, code string }{
		{"unselected exchange", exchange, "unsupported_grant_type"},
		{"device fields outside the base form", "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=" + strings.Repeat("A", 43), "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			baseTokenOperation(t, ordinary).Handler.ServeHTTP(w, wireRequest("token", tc.form, basic))
			var out struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != http.StatusBadRequest || store.calls != 0 || out.Error != tc.code {
				t.Fatal("ordinary base did not reject input before native effects", w.Code, out.Error)
			}
		})
	}
	if bytes.Contains(baseTokenOperation(t, ordinary).Wire.Definition, []byte("subject_token")) || bytes.Contains(baseTokenOperation(t, selected).Wire.Definition, []byte("device_code")) {
		t.Fatal("base advertised an unselected grant")
	}
	w := httptest.NewRecorder()
	baseTokenOperation(t, selected).Handler.ServeHTTP(w, wireRequest("token", exchange, basic))
	var token map[string]any
	if json.Unmarshal(w.Body.Bytes(), &token) != nil || w.Code != http.StatusOK || store.calls != 1 || len(token) != 5 || token["issued_token_type"] != oauth.AccessTokenType || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("base did not use selected native standard exchange", w.Code)
	}
}

func TestBaseTokenDebitsIPBeforeReadingMalformedForms(t *testing.T) {
	c, store, basic := featureFixture(t)
	f, err := oauthserverbase.NewFeature(t.Context(), baseConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	h := baseTokenOperation(t, f).Handler
	for attempt := range 121 {
		body := strings.NewReader("grant_type=%")
		r := wireRequest("token", "grant_type=%", basic)
		r.Body = io.NopCloser(body)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if attempt < 120 {
			if w.Code != http.StatusBadRequest || body.Len() != 0 {
				t.Fatal("admitted malformed form was not decoded and rejected", w.Code)
			}
		} else if w.Code != http.StatusTooManyRequests || body.Len() != len("grant_type=%") || w.Header().Get("Retry-After") == "" {
			t.Fatal("ordinary IP denial did not precede form parsing", w.Code)
		}
	}
	if store.calls != 0 {
		t.Fatal("malformed form reached native effects")
	}
}
