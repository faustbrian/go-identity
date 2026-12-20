//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
)

func TestReferencePostgresEnterpriseSSODiscovery(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOIDC: true,
		enterpriseSSODiscovery: &referenceEnterpriseSSODiscoveryProof{},
	})
}

type referenceEnterpriseSSODiscoveryProof struct{}

func (*referenceEnterpriseSSODiscoveryProof) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	current, err := c.Velocity.Native.Policy.Admit("identity.password.signin")
	if err != nil {
		t.Fatal(err)
	}
	policy, err := risk.NewSSODiscoveryPolicy(registrationRiskPolicyConfig(current.PolicyVersion, false))
	if err != nil {
		t.Fatal(err)
	}
	c.Velocity.Native.Policy = policy
	c.EnterpriseOIDC.Discovery = &reference.EnterpriseSSODiscoveryConfiguration{RequiresConfirmation: true}
	c.HTTPEnterpriseOIDC.Discovery = true
}

func (*referenceEnterpriseSSODiscoveryProof) prove(t *testing.T, ctx context.Context, browser *http.Client, origin string,
	features reference.FeatureSet, selected enterpriseProvisioned, c reference.StoreConfiguration,
) {
	t.Helper()
	codec, err := session.NewBrowserDeviceCodec(*c.HTTPPreAuth.Device)
	if err != nil {
		t.Fatal(err)
	}
	device, err := codec.Issue(ctx, time.Now(), otpTenant, origin)
	if err != nil {
		t.Fatal(err)
	}
	request := reference.SSODiscoveryRequest{TenantID: otpTenant, Peer: netip.MustParseAddr("192.0.2.45"),
		DeviceID: device.DeviceID(), Input: sso.DiscoverRequest{EmailOrDomain: "member@enterprise.example"}}
	want := sso.DiscoverResult{Matched: true, ProviderID: string(selected.provider), Protocol: "oidc", RequiresConfirmation: true}
	if result, err := features.DiscoverSSO(ctx, request); err != nil || result != want {
		t.Fatal("native discovery did not select the configured verified provider", result, err)
	}
	request.TenantID = identity.TenantID("another-tenant")
	if result, err := features.DiscoverSSO(ctx, request); !errors.Is(err, sso.ErrForbidden) || result != (sso.DiscoverResult{}) {
		t.Fatal("native discovery accepted another tenant", err)
	}
	endpoint, err := url.Parse(origin)
	if err != nil {
		t.Fatal(err)
	}
	issued := (&http.Response{Header: http.Header{"Set-Cookie": []string{device.CookieHeader()}}}).Cookies()
	if len(issued) != 1 {
		t.Fatal("native device owner did not issue one cookie")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	discoveryBrowser := *browser
	discoveryBrowser.Jar = jar
	browser = &discoveryBrowser
	browser.Jar.SetCookies(endpoint, issued)
	call := func(domain string, cookie bool) (int, sso.DiscoverResult) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/v1/sso/discover?emailOrDomain="+url.QueryEscape(domain), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Origin", origin)
		caller := browser
		if !cookie {
			copy := *browser
			copy.Jar = nil
			caller = &copy
		}
		response, err := caller.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return response.StatusCode, sso.DiscoverResult{}
		}
		var result sso.DiscoverResult
		if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		return response.StatusCode, result
	}
	if status, result := call("member@enterprise.example", true); status != http.StatusOK || result != want {
		t.Fatal("configured HTTPS discovery did not return the native safe projection", status, result)
	}
	if status, result := call("enterprise.example", false); status != http.StatusForbidden || result != (sso.DiscoverResult{}) {
		t.Fatal("HTTPS discovery accepted absent protected device custody", status)
	}
	if status, result := call("unconfigured.example", true); status != http.StatusOK || result != (sso.DiscoverResult{}) {
		t.Fatal("HTTPS discovery disclosed an unconfigured domain", status, result)
	}
}
