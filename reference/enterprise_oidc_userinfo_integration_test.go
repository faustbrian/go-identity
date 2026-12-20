//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"sync/atomic"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-sso"
)

func TestReferencePostgresEnterpriseOIDCUserInfoJourney(t *testing.T) {
	proof := &referenceEnterpriseOIDCUserInfoProof{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, organization: true,
		enterpriseOIDC: true, enterpriseOIDCUserInfo: proof})
	if proof.calls.Load() != 2 {
		t.Fatal("Reference did not perform exactly one configured UserInfo GET for each admitted original exchange")
	}
}

type referenceEnterpriseOIDCUserInfoProof struct {
	calls    atomic.Int32
	mismatch atomic.Bool
}

func (p *referenceEnterpriseOIDCUserInfoProof) configure(t *testing.T, c *reference.StoreConfiguration, provider *referenceEnterpriseIssuer) {
	t.Helper()
	// Select the fixture's existing mapped-mail registration, not its JIT
	// authority. The signed token retains the mailbox but omits verification.
	provider.jitMapping = true
	provider.assertedClaims = map[string]any{"work_mail": "linked@enterprise.example"}
	policy, err := sso.NewOIDCUserInfoPolicy(sso.OIDCUserInfoPolicySpec{Endpoint: provider.server.URL + "/userinfo", Method: "GET", Claims: []string{"work_mail", "verified_work_mail"}})
	if err != nil {
		t.Fatal(err)
	}
	c.EnterpriseOIDC.Login.Profiles[0].UserInfo = policy
	original := provider.server.Config.Handler
	provider.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/userinfo" {
			original.ServeHTTP(w, r)
			return
		}
		p.calls.Add(1)
		if r.Method != http.MethodGet || r.URL.RequestURI() != "/userinfo" || r.Header.Get("Authorization") != "Bearer fixture-provider-access" || r.Header.Get("Cookie") != "" {
			t.Error("Reference changed the selected UserInfo request or borrowed credential")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		subject := enterpriseProviderSubject
		if p.mismatch.Load() {
			subject = "another-enterprise-subject"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": subject, "work_mail": "linked@enterprise.example", "verified_work_mail": true})
	})
}

func (p *referenceEnterpriseOIDCUserInfoProof) prove(t *testing.T, ctx context.Context, base *http.Client, origin string, features reference.FeatureSet, provider *referenceEnterpriseIssuer, selected enterpriseProvisioned) {
	t.Helper()
	proveReferenceEnterpriseOIDCJourney(t, ctx, base, origin, features, provider, selected)
	if p.calls.Load() != 1 {
		t.Fatal("opted-in Reference silently completed with ID-token-only evidence")
	}
	p.mismatch.Store(true)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := *base
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	post := func(path string, input any, key string, output any) {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK || json.NewDecoder(response.Body).Decode(output) != nil {
			t.Fatal("prepare genuine UserInfo-denial browser", response.StatusCode)
		}
	}
	var flow struct{ FlowID string }
	post("/v1/session/preauth-issue", map[string]string{"method": "sso-oidc"}, "", &flow)
	var started struct{ AuthorizationURL, TransactionID string }
	post("/v1/sso/signin-start", map[string]string{"flowID": flow.FlowID, "commandID": string(enterpriseCommand(t)), "providerID": string(selected.provider), "callback": origin + "/enterprise/complete", "errorCallback": origin + "/enterprise/error"}, "userinfo-denial", &started)
	external := *provider.server.Client()
	external.CheckRedirect = client.CheckRedirect
	authorization, err := external.Get(started.AuthorizationURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = authorization.Body.Close()
	callback := authorization.Header.Get("Location")
	if authorization.StatusCode != http.StatusSeeOther || callback == "" {
		t.Fatal("provider did not return original callback")
	}
	posts := provider.posts.Load()
	response, err := client.Get(callback)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode == http.StatusSeeOther || len(response.Cookies()) != 0 || response.Header.Get("Location") != "" || provider.posts.Load() != posts+1 || p.calls.Load() != 2 {
		t.Fatal("mismatched UserInfo exposed a local session, continuation or alternate exchange", response.StatusCode)
	}
	response, err = client.Get(callback)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if len(response.Cookies()) != 0 || response.Header.Get("Location") != "" || provider.posts.Load() != posts+1 || p.calls.Load() != 2 {
		t.Fatal("UserInfo refusal replay repeated external work or disclosed credentials")
	}
}
