package ssohttp

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
)

func TestBreakGlassIssueFeaturePreservesOwnedKeyedBrowserProfile(t *testing.T) {
	c, owner, rate, _ := breakGlassIssueHandlerFixture(t)
	feature, err := NewBreakGlassIssueFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	ops := feature.Operations()
	if feature.ID() != "sso" || len(ops) != 1 || owner.calls != 0 || rate.calls != 0 {
		t.Fatal("construction selected unrelated work or invoked a borrowed owner")
	}
	op := ops[0]
	wantCSRF := identityhttp.CSRFPolicy{Mode: identityhttp.CSRFSessionState, TokenHeader: "X-CSRF-Token", RefererFallback: identityhttp.RefererFallbackDeny}
	if op.Record.OperationID != breakGlassIssueOperation || op.Record.Idempotency != "keyed" || op.Record.RatePolicy != "rate.admin" || op.Record.CSRFOrigin != wantCSRF || op.Route.Method != http.MethodPost || op.Route.Path != breakGlassIssuePath || op.Route.CSRF != wantCSRF || op.Route.RatePolicy != "rate.admin" {
		t.Fatal("factory lost exact canonical keyed stored-synchronizer profile")
	}
	cookie, err := c.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	wantWire := breakGlassIssueWire(cookie.Name)
	if op.Wire == nil || !bytes.Equal(op.Wire.Definition, wantWire.Definition) || len(op.Wire.SecuritySchemes) != len(wantWire.SecuritySchemes) {
		t.Fatal("factory substituted a summary or another operation's wire")
	}
	for i, scheme := range wantWire.SecuritySchemes {
		if op.Wire.SecuritySchemes[i].Name != scheme.Name || !bytes.Equal(op.Wire.SecuritySchemes[i].Definition, scheme.Definition) {
			t.Fatal("wire lost original configured cookie or synchronizer")
		}
	}
}

func TestBreakGlassIssueFeatureSelectedDispatchAndOpenAPI(t *testing.T) {
	c, owner, rate, request := breakGlassIssueHandlerFixture(t)
	feature, err := NewBreakGlassIssueFeature(c)
	if err != nil {
		t.Fatal(err)
	}
	services := identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}}
	selected, err := identityhttp.NewSelectedHandler(services)
	if err != nil {
		t.Fatal(err)
	}
	off, err := identityhttp.NewSelectedHandler(identityhttp.FeatureServices{})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	off.ServeHTTP(w, request(breakGlassIssueBody))
	if w.Code != http.StatusNotFound || owner.calls != 0 || rate.calls != 0 {
		t.Fatal("unselected factory exposed native issuance")
	}
	w = httptest.NewRecorder()
	selected.ServeHTTP(w, request(breakGlassIssueBody))
	var fresh map[string]json.RawMessage
	if w.Code != http.StatusOK || owner.calls != 1 || rate.calls != 1 || json.Unmarshal(w.Body.Bytes(), &fresh) != nil || len(fresh["capability"]) == 0 || len(fresh["expiresAt"]) == 0 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("selected dispatch did not preserve the raw acknowledged reveal")
	}
	owner.result.Reveal, owner.result.ExpiresAt = nil, time.Time{}
	w = httptest.NewRecorder()
	selected.ServeHTTP(w, request(breakGlassIssueBody))
	var retained map[string]json.RawMessage
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &retained) != nil || retained["capability"] != nil || retained["expiresAt"] != nil || !bytes.Equal(retained["commandID"], fresh["commandID"]) {
		t.Fatal("selected retry altered original command metadata or redisclosed")
	}
	r := request(breakGlassIssueBody)
	r.URL.Path = "/v1/sso/break-glass/consume"
	w = httptest.NewRecorder()
	selected.ServeHTTP(w, r)
	if w.Code != http.StatusNotFound || owner.calls != 2 || rate.calls != 2 {
		t.Fatal("issue-only feature exposed consume or entered another operation")
	}

	ops, err := identityhttp.NewOperationDescriptors(services)
	if err != nil {
		t.Fatal(err)
	}
	policy := identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}
	_, document, err := identityhttp.NewRouter(policy, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if json.Unmarshal(document.JSON(), &doc) != nil {
		t.Fatal("invalid selected OpenAPI")
	}
	paths := doc["paths"].(map[string]any)
	if len(paths) != 1 || paths[breakGlassIssuePath] == nil {
		t.Fatal("issue feature advertised another route")
	}
	methods := paths[breakGlassIssuePath].(map[string]any)
	if len(methods) != 1 || methods["post"].(map[string]any)["operationId"] != breakGlassIssueOperation {
		t.Fatal("wire lost its exact owned POST operation")
	}
	_, noDocument, err := identityhttp.NewRouter(policy, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if json.Unmarshal(noDocument.JSON(), &doc) != nil || len(doc["paths"].(map[string]any)) != 0 {
		t.Fatal("unselected issuance was advertised")
	}
}

func TestBreakGlassIssueFeatureRejectsInvalidRawDependencies(t *testing.T) {
	c, owner, rate, _ := breakGlassIssueHandlerFixture(t)
	for _, mutate := range []func(*BreakGlassIssueConfig){
		func(c *BreakGlassIssueConfig) { c.Owner = nil },
		func(c *BreakGlassIssueConfig) { var owner *breakGlassIssueTestOwner; c.Owner = owner },
		func(c *BreakGlassIssueConfig) { c.AdminRate = nil },
		func(c *BreakGlassIssueConfig) { c.Sessions = nil },
		func(c *BreakGlassIssueConfig) { c.Now = nil },
		func(c *BreakGlassIssueConfig) { c.TrustedOrigins = nil },
		func(c *BreakGlassIssueConfig) { c.MaximumDuration = 0 },
	} {
		copy := c
		mutate(&copy)
		feature, err := NewBreakGlassIssueFeature(copy)
		if !errors.Is(err, identityhttp.ErrInvalidInput) || feature.ID() != "" || len(feature.Operations()) != 0 {
			t.Fatal("factory returned a partial feature without its raw dependencies")
		}
	}
	if owner.calls != 0 || rate.calls != 0 {
		t.Fatal("failed construction invoked a borrowed owner")
	}
}
