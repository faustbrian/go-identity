package ssohttp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

const domainChallengeBody = `{"method":"dns-txt","providerID":"configured-provider","providerVersion":1,"claimID":"claim","domain":"example.com","expectedOwnershipVersion":3,"claimVersion":1}`
const domainVerifyBody = `{"method":"dns-txt","providerID":"configured-provider","providerVersion":1,"claimID":"claim","domain":"example.com","expectedOwnershipVersion":3,"claimVersion":1,"challengeVersion":1}`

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
	undersized.Network.Limits.MaximumFields = 7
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
	if owner.challenges != 1 || owner.verifications != 1 || owner.issue.ProviderID != "configured-provider" || owner.verify.ProviderID != "configured-provider" || owner.verify.Generation != 1 || owner.issue.Method != sso.DomainProofDNS || owner.verify.Method != sso.DomainProofDNS || owner.browser.Cookie.Token() != cookie || admin.calls != 1 || admin.operation != "identity.sso.domain-challenge" || admin.user == "" || provider.calls != 1 || provider.operation != "identity.sso.domain-verify" || provider.provider != "configured-provider" {
		t.Fatal("transport changed original custody or canonical rate split")
	}
	for _, input := range []struct {
		path, body, key string
		status          int
	}{{"/v1/sso/domain-challenge", domainChallengeBody, "forbidden-key", 400}, {"/v1/sso/domain-verify", domainVerifyBody, "", 400}, {"/v1/sso/domain-verify", strings.Replace(domainVerifyBody, "configured-provider", "foreign-provider", 1), "wrong-provider", 403}, {"/v1/sso/domain-verify", strings.TrimSuffix(domainVerifyBody, "}") + `,"evidence":"untrusted"}`, "extra-evidence", 400},
		{"/v1/sso/domain-challenge", strings.Replace(domainChallengeBody, `"dns-txt"`, `"dns"`, 1), "", 400},
		{"/v1/sso/domain-challenge", strings.Replace(domainChallengeBody, `"method":"dns-txt",`, "", 1), "", 400},
		{"/v1/sso/domain-challenge", strings.Replace(domainChallengeBody, `"dns-txt"`, `null`, 1), "", 400},
		{"/v1/sso/domain-verify", strings.Replace(domainVerifyBody, `"dns-txt"`, `"HTTPS-well-known"`, 1), "unknown-method", 400}} {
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

// domainProjectionOwner returns committed native results so the HTTP
// projection checks for the HTTPS well-known method run.
type domainProjectionOwner struct {
	issue       sso.NativeDomainChallengeRequest
	verify      sso.NativeDomainVerificationRequest
	ownerAsDNS  bool
	proofMethod organization.DomainMethod
	command     identity.CommandID
	now         time.Time
}

func (o *domainProjectionOwner) completion(operation, record string, before, after uint64) identity.CommandResult {
	op := identity.FeatureOperation{Owner: "sso", OperationID: operation, SchemaID: operation + ".v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	bound := identity.CommandBinding{CommandID: o.command, TenantID: testTenant, UserID: "directory-owner", ActorID: "directory-owner", ActorKind: authorization.SubjectUser,
		OperationID: operation, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "domain-policy", PolicyVersion: 1, CorrelationID: string(o.command), RecordID: record}
	return identity.CommandResult{Binding: bound, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "domain-audit", Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: before, AfterVersion: after}}
}

func (o *domainProjectionOwner) ChallengeDomain(_ context.Context, _ DomainBrowser, r sso.NativeDomainChallengeRequest) (sso.NativeDomainChallengeResult, error) {
	o.issue = r
	owner := "https://" + r.Domain + "/.well-known/golib-sso"
	if o.ownerAsDNS {
		owner = "_golib-sso." + r.Domain + "."
	}
	return sso.NativeDomainChallengeResult{Completion: o.completion(domainChallengeOperation, r.ClaimID, 0, 1), Publication: sso.NativeDomainChallengePublication{
		ProviderID: r.ProviderID, ProviderVersion: r.ProviderVersion, ClaimID: r.ClaimID, Domain: r.Domain, Owner: owner, Value: "golib-sso=" + strings.Repeat("a", 64),
		OwnershipVersion: r.OwnershipVersion, ClaimVersion: r.ClaimVersion, Generation: 1, IssuedAt: o.now.Add(-time.Minute), ExpiresAt: o.now.Add(time.Hour), Method: r.Method}}, nil
}

func (o *domainProjectionOwner) VerifyDomain(_ context.Context, b DomainBrowser, r sso.NativeDomainVerificationRequest) (organization.DomainEvidenceResult, error) {
	o.verify = r
	var out organization.DomainEvidenceResult
	out.Receipt = o.completion(string(organization.ApplyDomainProof), "configured-organization", r.OwnershipVersion, r.OwnershipVersion+1)
	out.Proof = organization.DomainProof{TenantID: b.TenantID, OrganizationID: "configured-organization", ClaimID: organization.ID(r.ClaimID), Domain: r.Domain, ClaimVersion: r.ClaimVersion, ProofVersion: 1,
		Method: o.proofMethod, ObservedAt: o.now.Add(-time.Second), ExpiresAt: o.now.Add(time.Hour)}
	return out, nil
}

func TestDomainVerificationHTTPProjectsTheHTTPSWellKnownMethod(t *testing.T) {
	c, _, _, cookie, csrf := directoryHTTPFixture(t)
	c.Network.Limits.MaximumFields = 16
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	owner := &domainProjectionOwner{command: command, now: c.Now(), proofMethod: organization.DomainHTTPS}
	feature, err := NewDomainVerificationFeature(DomainVerificationConfig{Network: c.Network, TrustedOrigins: c.TrustedOrigins, Cookie: c.Cookie, Sessions: c.Sessions, Owner: owner,
		AdminRate: &domainTransportAdmin{}, ProviderRate: &domainTransportProviderRate{}, ProviderID: "configured-provider", OrganizationID: "configured-organization", Now: c.Now, MaximumDuration: c.MaximumDuration})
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
	serve := func(path, body, key string) (int, map[string]any) {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, strings.NewReader(body))
		r.Host, r.TLS, r.RemoteAddr = "tenant.example", &tls.ConnectionState{}, "192.0.2.17:32100"
		r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: cookie})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://tenant.example")
		r.Header.Set("X-CSRF-Token", csrf)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	challenge := strings.Replace(domainChallengeBody, `"dns-txt"`, `"https-well-known"`, 1)
	verify := strings.Replace(domainVerifyBody, `"dns-txt"`, `"https-well-known"`, 1)
	if status, out := serve("/v1/sso/domain-challenge", challenge, ""); status != http.StatusOK || owner.issue.Method != sso.DomainProofHTTPS || out["method"] != "https-well-known" || out["owner"] != "https://example.com/.well-known/golib-sso" {
		t.Fatal("HTTPS challenge did not reach the owner as HTTPS or project its well-known URL", status, out)
	}
	owner.ownerAsDNS = true
	if status, _ := serve("/v1/sso/domain-challenge", challenge, ""); status != http.StatusServiceUnavailable {
		t.Fatal("a DNS owner returned for an HTTPS challenge was projected", status)
	}
	if status, out := serve("/v1/sso/domain-verify", verify, "https-verify"); status != http.StatusOK || owner.verify.Method != sso.DomainProofHTTPS || out["method"] != "https-well-known" {
		t.Fatal("HTTPS verification did not reach the owner as HTTPS or project its method", status, out)
	}
	owner.proofMethod = organization.DomainDNS
	if status, _ := serve("/v1/sso/domain-verify", verify, "https-verify-dns-proof"); status != http.StatusServiceUnavailable {
		t.Fatal("a DNS proof returned for an HTTPS verification was projected", status)
	}
}
