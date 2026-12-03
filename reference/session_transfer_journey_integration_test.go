//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authorization "github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

const referenceTransferTarget = "https://transfer-target.example"

type referenceSessionTransferPolicy struct{}

func (referenceSessionTransferPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if string(r.Tenant) == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser {
		if (r.Action == "identity.session.transfer-generate" || r.Action == "identity.session.transfer-consume") &&
			(r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(r.Subject.ID) || r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action)) {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

func configureReferenceSessionTransfer(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	key, err := session.NewDigestKey(13, bytes.Repeat([]byte{141}, 32))
	if err != nil {
		t.Fatal(err)
	}
	issuer := c.PasswordSignup.Issuer
	issuer.Audience = c.Session.Native.Validation.Audience
	c.Session.TransferIssuancePredecessor = "session_issuances_purpose_v3"
	c.HTTPSession.Transfer = &reference.HTTPSessionTransferConfiguration{TargetOrigin: referenceTransferTarget,
		TargetActor: c.PasswordSignup.PreAuth.ActorID, TargetPolicy: "reference-transfer-target", TargetLookupKey: key,
		Issuer: issuer, Preparation: c.PasswordSignup.Preparation, Deployment: "reference-transfer", EnvelopeKey: "issue-envelope"}
}

func TestReferencePostgresSessionTransferHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionTransfer: true})
}

func proveReferenceTransferRoutesDisabled(t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies, config reference.ReferenceConfig, workers []deliverypg.WorkerConfig) {
	t.Helper()
	stores, err := reference.ComposeStores(c, deps)
	if err != nil {
		t.Fatal("compose graph with transfer routes disabled", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if e := stores.Close(bounded); e != nil {
			t.Error(e)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	work, err := reference.ComposeWorkers(stores, providers, workers...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, work)
	if err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(config, deps, features)
	if err != nil {
		t.Fatal(err)
	}
	// This is an opt-out on the *same* populated database. Do not apply a
	// second migration or recreate the predecessor to make readiness pass.
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize retained history", err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("disabling transfer removed readiness on the installed history", ready.Failures)
	}
	listener := httptest.NewTLSServer(server.Handler())
	defer listener.Close()
	for _, operation := range []string{"transfer-generate", "transfer-consume"} {
		path := "/v1/session/" + operation
		if bytes.Contains(server.OpenAPI().JSON(), []byte(path)) {
			t.Fatal("disabled transfer route is advertised", operation)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, listener.URL+path, bytes.NewBufferString("{}"))
		if err != nil {
			t.Fatal(err)
		}
		r.Host = "transfer-target.example"
		r.Header.Set("Origin", referenceTransferTarget)
		r.Header.Set("Content-Type", "application/json")
		out, err := listener.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = out.Body.Close()
		if out.StatusCode != http.StatusNotFound || len(out.Cookies()) != 0 {
			t.Fatal("disabled transfer route responded", operation, out.StatusCode)
		}
	}
}

// Both endpoints must serve the selected Reference handler over real local TLS.
// Base addresses the disposable listener; Origin preserves its configured DNS
// authority without requiring a machine-wide resolver or certificate change.
// The client transport must preserve request.Host rather than rewrite it.
type referenceTransferTLSEndpoint struct {
	Client *http.Client
	Base   string
	Origin string
}

// Call only from liveStores.afterEmailSignin. The existing registration fixture
// verifies the address and compares the password before supplying these cookies.
// This helper does not manufacture users, pre-auth flows, proofs or sessions.
func proveReferenceSessionTransferTLS(t *testing.T, ctx context.Context, source, target referenceTransferTLSEndpoint, tenant identity.TenantID, user identity.UserID, sessionCookieName string, sourceCookies []*http.Cookie, sourceCSRF string) {
	t.Helper()
	if source.Origin == target.Origin || sourceCSRF == "" {
		t.Fatal("transfer journey requires distinct origins and genuine browser synchronizer custody")
	}
	for _, endpoint := range []referenceTransferTLSEndpoint{source, target} {
		origin, err := url.Parse(endpoint.Origin)
		if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || endpoint.Client == nil || !strings.HasPrefix(endpoint.Base, "https://") {
			t.Fatal("transfer journey requires configured HTTPS authorities and real TLS clients")
		}
	}
	call := func(endpoint referenceTransferTLSEndpoint, method, path, key, csrf, bearer string, cookies []*http.Cookie, body any) (*http.Response, []byte) {
		t.Helper()
		var input io.Reader
		if body != nil {
			wire, err := json.Marshal(body)
			if err != nil {
				t.Fatal("transfer request encoding failed")
			}
			input = bytes.NewReader(wire)
		}
		request, err := http.NewRequestWithContext(ctx, method, endpoint.Base+path, input)
		if err != nil {
			t.Fatal("transfer request construction failed")
		}
		origin, _ := url.Parse(endpoint.Origin)
		request.Host = origin.Host
		request.Header.Set("Origin", endpoint.Origin)
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		if csrf != "" {
			request.Header.Set("X-CSRF-Token", csrf)
		}
		if bearer != "" {
			request.Header.Set("Authorization", "Bearer "+bearer)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		client := *endpoint.Client
		client.Jar = nil
		client.Timeout = 5 * time.Second
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("transfer HTTPS request failed")
		}
		wire, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(wire) > 16384 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("transfer response lost bounded, closed, non-cacheable delivery")
		}
		return response, wire
	}
	read := func(endpoint referenceTransferTLSEndpoint, bearer string, cookies []*http.Cookie, authenticated bool) sessionhttp.GetResponse {
		t.Helper()
		response, wire := call(endpoint, http.MethodGet, "/v1/session/get", "", "", bearer, cookies, nil)
		var state sessionhttp.GetResponse
		if len(response.Header.Values("Set-Cookie")) != 0 {
			t.Fatal("transfer admission issued a cookie")
		}
		if response.StatusCode == http.StatusOK {
			if json.Unmarshal(wire, &state) != nil || state.Authenticated != authenticated {
				t.Fatal("transfer admission returned the wrong authentication state")
			}
		} else if authenticated || response.StatusCode != http.StatusBadRequest && response.StatusCode != http.StatusMisdirectedRequest {
			t.Fatal("transfer admission returned an unexpected status", response.StatusCode)
		}
		if authenticated && (state.Principal == nil || state.Principal.TenantID != tenant || state.Principal.UserID != user || state.Session == nil) {
			t.Fatal("transfer admission did not identify the original verified user")
		}
		if !authenticated && (state.Principal != nil || state.Session != nil) {
			t.Fatal("denied transfer admission exposed principal or session metadata")
		}
		return state
	}
	before := read(source, "", sourceCookies, true)
	var sourceToken string
	for _, cookie := range sourceCookies {
		if cookie.Name == sessionCookieName {
			sourceToken = cookie.Value
		}
	}
	if sourceToken == "" {
		t.Fatal("verified password browser did not supply the selected session cookie")
	}
	response, wire := call(target, http.MethodPost, "/v1/session/preauth-issue", "", "", "", nil, map[string]string{"method": "transfer-target"})
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &flow) != nil || !flow.Issued || flow.CommitOutcome != "committed" || flow.FlowID == "" {
		t.Fatal("selected target flow was not issued", response.StatusCode)
	}
	sent := response.Cookies()
	if len(sent) != 1 || sent[0].Name != "__Host-identity_flow" {
		t.Fatal("target opening did not emit exactly one flow cookie")
	}
	flowCookie := sent[0]
	// The native cookie floors remaining lifetime, and the HTTP Expires field
	// rounds the absolute timestamp down to seconds. Neither may extend custody.
	if flowCookie.Value == "" || !flowCookie.Secure || !flowCookie.HttpOnly || flowCookie.Domain != "" || flowCookie.Path != "/" || flowCookie.SameSite != http.SameSiteLaxMode || flowCookie.MaxAge < 1 || flowCookie.MaxAge > 300 || flowCookie.Expires.After(flow.ExpiresAt) || flow.ExpiresAt.Sub(flowCookie.Expires) >= 2*time.Second || bytes.Contains(wire, []byte(flowCookie.Value)) {
		t.Fatal("target flow lost original host-only cookie custody")
	}
	targetCookies := []*http.Cookie{flowCookie}
	read(target, "", targetCookies, false)
	read(target, sourceToken, nil, false)
	generateBody := map[string]string{"flowID": string(flow.FlowID)}
	started := time.Now()
	response, wire = call(source, http.MethodPost, "/v1/session/transfer-generate", "reference-transfer-generate", sourceCSRF, "", sourceCookies, generateBody)
	completed := time.Now()
	var generated struct {
		CommitOutcome string    `json:"commitOutcome"`
		CommandID     string    `json:"commandID"`
		Proof         string    `json:"proof"`
		ExpiresAt     time.Time `json:"expiresAt"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &generated) != nil || generated.CommitOutcome != "committed" || generated.CommandID == "" || generated.Proof == "" || !started.Before(generated.ExpiresAt) || generated.ExpiresAt.After(completed.Add(3*time.Minute)) || generated.ExpiresAt.After(before.Session.ExpiresAt) || generated.ExpiresAt.After(flow.ExpiresAt) || len(response.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("source browser did not generate one bounded response-only transfer proof", response.StatusCode)
	}
	response, wire = call(source, http.MethodPost, "/v1/session/transfer-generate", "reference-transfer-generate", sourceCSRF, "", sourceCookies, generateBody)
	var generationRetry struct {
		CommitOutcome string `json:"commitOutcome"`
		CommandID     string `json:"commandID"`
		Proof         string `json:"proof"`
		Token         string `json:"token"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &generationRetry) != nil || generationRetry.CommitOutcome != "committed" || generationRetry.CommandID != generated.CommandID || generationRetry.Proof != "" || generationRetry.Token != "" || len(response.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("same-key source retry redelivered credentials or changed command metadata", response.StatusCode)
	}
	consumeBody := map[string]string{"flowID": string(flow.FlowID), "proof": generated.Proof}
	response, wire = call(target, http.MethodPost, "/v1/session/transfer-consume", "reference-transfer-consume", "", "", targetCookies, consumeBody)
	var consumed struct {
		CommitOutcome string `json:"commitOutcome"`
		CommandID     string `json:"commandID"`
		Token         string `json:"token"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &consumed) != nil || consumed.CommitOutcome != "committed" || consumed.CommandID == "" || consumed.Token == "" || consumed.Token == sourceToken || len(response.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("target did not redeem the original flow and proof into one response-only child", response.StatusCode)
	}
	child := read(target, consumed.Token, nil, true)
	if child.Session.ID == before.Session.ID || !child.Session.IssuedAt.Equal(before.Session.IssuedAt) || !child.Session.LastActivityAt.Equal(before.Session.LastActivityAt) || !child.Session.ExpiresAt.Equal(before.Session.ExpiresAt) || !child.Session.AbsoluteExpiresAt.Equal(before.Session.AbsoluteExpiresAt) {
		t.Fatal("transferred sibling changed original identity or session lifetime")
	}
	read(target, "", sourceCookies, false)
	read(source, consumed.Token, nil, false)
	wrongOrigin := target
	wrongOrigin.Origin = source.Origin
	read(wrongOrigin, consumed.Token, nil, false)
	response, wire = call(target, http.MethodPost, "/v1/session/transfer-consume", "reference-transfer-consume", "", "", targetCookies, consumeBody)
	var consumeRetry struct {
		CommitOutcome string `json:"commitOutcome"`
		CommandID     string `json:"commandID"`
		Token         string `json:"token"`
		Proof         string `json:"proof"`
	}
	if response.StatusCode != http.StatusOK || json.Unmarshal(wire, &consumeRetry) != nil || consumeRetry.CommitOutcome != "committed" || consumeRetry.CommandID != consumed.CommandID || consumeRetry.Token != "" || consumeRetry.Proof != "" || len(response.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("same-key target retry redelivered credentials or changed original metadata", response.StatusCode)
	}
	after := read(source, "", sourceCookies, true)
	if *before.Session != *after.Session {
		t.Fatal("response-only transfer changed the source browser session")
	}
	read(target, consumed.Token, nil, true)
	response, wire = call(source, http.MethodPost, "/v1/session/signout", "", sourceCSRF, "", sourceCookies, map[string]string{})
	if response.StatusCode != http.StatusOK || !bytes.Contains(wire, []byte(`"signedOut":true`)) {
		t.Fatal("original browser logout did not commit", response.StatusCode)
	}
	read(target, consumed.Token, nil, false)
}
