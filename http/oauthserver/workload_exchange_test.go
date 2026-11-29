package oauthserverhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	oauth "github.com/faustbrian/go-oauth-server"
)

func TestWorkloadHTTPExchangeIsExplicitAndUsesStandardResponse(t *testing.T) {
	ctx := context.Background()
	withoutPolicy, _, _ := featureFixture(t)
	if _, err := NewFeatureWithWorkloadExchange(ctx, withoutPolicy); err == nil {
		t.Fatal("exchange was selected without the native workload policy")
	}
	c, store, basic := featureFixture(t, func(cfg *oauth.Config) {
		cfg.WorkloadExchange = &oauth.WorkloadExchangePolicy{ClockUncertainty: time.Second}
	})
	disabledToken := c
	disabledToken.Token = false
	if _, err := NewFeatureWithWorkloadExchange(ctx, disabledToken); err == nil {
		t.Fatal("exchange implicitly registered an unselected token route")
	}
	form := url.Values{
		"grant_type": {string(oauth.TokenExchangeGrant)}, "subject_token": {strings.Repeat("A", 43)},
		"subject_token_type": {oauth.AccessTokenType}, "resource": {"https://resource.example"}, "scope": {"identity:read"},
	}.Encode()
	readToken := func(feature identityhttp.Feature) identityhttp.OperationDescriptor {
		t.Helper()
		for _, op := range feature.Operations() {
			if op.Record.OperationID == "identity.oauth-server.token" {
				return op
			}
		}
		t.Fatal("configured OAuth token route missing")
		return identityhttp.OperationDescriptor{}
	}
	base, err := NewFeature(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	baseToken := readToken(base)
	w := httptest.NewRecorder()
	baseToken.Handler.ServeHTTP(w, wireRequest("token", form, basic))
	if w.Code != http.StatusBadRequest || store.calls != 0 || bytes.Contains(baseToken.Wire.Definition, []byte("subject_token")) {
		t.Fatal("default token feature accepted or advertised the disabled grant", w.Code)
	}
	selected, err := NewFeatureWithWorkloadExchange(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{selected}})
	if err != nil {
		t.Fatal(err)
	}
	handler, document, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: c.MaximumDuration, Document: identityhttp.DocumentConfig{Title: "Workload access exchange", Version: "1"}}, operations, nil)
	if err != nil {
		t.Fatal("selected exchange router and OpenAPI", err)
	}
	for _, field := range []string{"subject_token", "subject_token_type", "issued_token_type"} {
		if !bytes.Contains(document.JSON(), []byte(field)) {
			t.Fatal("selected operation omitted a standard exchange wire field", field)
		}
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, wireRequest("token", form, basic))
	var exchanged map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &exchanged); err != nil || w.Code != http.StatusOK || store.calls != 1 ||
		string(exchanged["issued_token_type"]) != `"`+oauth.AccessTokenType+`"` || len(exchanged) != 5 ||
		len(exchanged["access_token"]) != 45 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("selected workload exchange did not deliver only the standard opaque access response", w.Code)
	}
	assertDocumentedResponse(t, document, "token", w)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, wireRequest("token", "grant_type=client_credentials&scope=identity%3Aread", basic))
	if w.Code != http.StatusOK || store.calls != 2 || bytes.Contains(w.Body.Bytes(), []byte("issued_token_type")) {
		t.Fatal("workload exchange changed the existing client credentials response", w.Code)
	}
	assertDocumentedResponse(t, document, "token", w)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, wireRequest("token", form+"&actor_token=not-selected", basic))
	if w.Code != http.StatusBadRequest || store.calls != 2 {
		t.Fatal("an actor override reached the native token owner", w.Code)
	}
	store.mode = "unknown"
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, wireRequest("token", form, basic))
	if w.Code != http.StatusServiceUnavailable || store.calls != 3 || bytes.Contains(w.Body.Bytes(), []byte("access_token")) {
		t.Fatal("an unconfirmed exchange disclosed access custody", w.Code)
	}
	assertDocumentedResponse(t, document, "token", w)
}
