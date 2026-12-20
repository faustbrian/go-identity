package ssohttp

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const domainChallengeBody = `{"providerID":"configured-provider","providerVersion":1,"claimID":"claim","domain":"example.com","expectedOwnershipVersion":3,"claimVersion":1}`
const domainVerifyBody = `{"providerID":"configured-provider","providerVersion":1,"claimID":"claim","domain":"example.com","expectedOwnershipVersion":3,"claimVersion":1,"challengeVersion":1}`

type domainTransportOwner struct {
	challenges, verifications int
	browser                   DomainBrowser
	issue                     sso.NativeDomainChallengeRequest
	verify                    sso.NativeDomainVerificationRequest
}

func (o *domainTransportOwner) ChallengeDomain(_ context.Context, b DomainBrowser, r sso.NativeDomainChallengeRequest) (sso.NativeDomainChallengeResult, error) {
	o.challenges++
	o.browser, o.issue = b, r
	return sso.NativeDomainChallengeResult{}, sso.ErrForbidden
}
func (o *domainTransportOwner) VerifyDomain(_ context.Context, b DomainBrowser, r sso.NativeDomainVerificationRequest) (organization.DomainEvidenceResult, error) {
	o.verifications++
	o.browser, o.verify = b, r
	return organization.DomainEvidenceResult{}, sso.ErrForbidden
}

type domainTransportAdmin struct {
	calls     int
	operation string
	user      identity.UserID
}

func (*domainTransportAdmin) Configured() bool { return true }
func (a *domainTransportAdmin) AdmitSSODomainChallenge(_ context.Context, _ identityhttp.NetworkFacts, operation string, user identity.UserID) (time.Duration, error) {
	a.calls++
	a.operation, a.user = operation, user
	return 0, nil
}

type domainTransportProviderRate struct {
	calls               int
	operation, provider string
}

func (*domainTransportProviderRate) Configured() bool { return true }
func (p *domainTransportProviderRate) AdmitProviderIP(_ context.Context, _ identityhttp.NetworkFacts, operation, provider string) (identityhttp.AuthRateResult, error) {
	p.calls++
	p.operation, p.provider = operation, provider
	return identityhttp.AuthRateResult{Allowed: true}, nil
}

func TestDomainVerificationHTTPPreservesBrowserProviderAndSplitRateCustody(t *testing.T) {
	c, _, _, cookie, csrf := directoryHTTPFixture(t)
	c.Network.Limits.MaximumFields = 16
	owner, admin, provider := &domainTransportOwner{}, &domainTransportAdmin{}, &domainTransportProviderRate{}
	configuration := DomainVerificationConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, Owner: owner, AdminRate: admin, ProviderRate: provider, ProviderID: "configured-provider", OrganizationID: "configured-organization", Now: c.Now, MaximumDuration: c.MaximumDuration}
	undersized := configuration
	undersized.Network.Limits.MaximumFields = 6
	if _, err := NewDomainVerificationFeature(undersized); err == nil {
		t.Fatal("configuration unable to accept exact verification input was admitted")
	}
	feature, err := NewDomainVerificationFeature(configuration)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	router, _, err := identityhttp.NewRouter(identityhttp.TransportPolicy{Network: c.Network, HandlerTimeout: time.Second, Document: identityhttp.DocumentConfig{Title: "Identity", Version: "1"}}, ops, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := func(path, body, key string) *http.Request {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
		r.Host, r.TLS, r.RemoteAddr = "tenant.example", &tls.ConnectionState{}, "192.0.2.17:32100"
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: cookie})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("X-CSRF-Token", csrf)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		return r
	}
	for _, input := range []struct{ path, body, key string }{{"/v1/sso/domain-challenge", domainChallengeBody, ""}, {"/v1/sso/domain-verify", domainVerifyBody, "original-domain-verify"}} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, request(input.path, input.body, input.key))
		if w.Code != http.StatusForbidden {
			t.Fatalf("native denial was not preserved: %d", w.Code)
		}
	}
	if owner.challenges != 1 || owner.verifications != 1 || owner.issue.ProviderID != "configured-provider" || owner.verify.ProviderID != "configured-provider" || owner.verify.Generation != 1 || owner.browser.Cookie.Token() != cookie || admin.calls != 1 || admin.operation != "identity.sso.domain-challenge" || admin.user == "" || provider.calls != 1 || provider.operation != "identity.sso.domain-verify" || provider.provider != "configured-provider" {
		t.Fatal("transport changed original custody or canonical rate split")
	}
	for _, input := range []struct {
		path, body, key string
		status          int
	}{{"/v1/sso/domain-challenge", domainChallengeBody, "forbidden-key", 400}, {"/v1/sso/domain-verify", domainVerifyBody, "", 400}, {"/v1/sso/domain-verify", strings.Replace(domainVerifyBody, "configured-provider", "foreign-provider", 1), "wrong-provider", 403}, {"/v1/sso/domain-verify", strings.TrimSuffix(domainVerifyBody, "}") + `,"evidence":"untrusted"}`, "extra-evidence", 400}} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, request(input.path, input.body, input.key))
		if w.Code != input.status {
			t.Fatalf("invalid transport got %d want %d", w.Code, input.status)
		}
	}
	if owner.challenges != 1 || owner.verifications != 1 {
		t.Fatal("invalid transport reached native owner")
	}
}
