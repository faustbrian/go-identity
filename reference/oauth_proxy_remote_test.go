package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	authentication "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthproxy "github.com/faustbrian/go-identity/oauth/proxy"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
)

func TestOAuthProxyInitiationOptInRejectsBrowserAndWrongApplication(t *testing.T) {
	pool, c := oauthProxyProductionConfiguration(t)
	c.Initiation = &reference.HTTPOAuthProxyInitiationConfiguration{Endpoint: "https://production.example/oauth2/proxy/start"}
	owner, err := reference.NewOAuthProxyProduction(pool, c)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Host = "other.example" },
		func(r *http.Request) { r.Header.Set("Origin", "https://preview.example") },
		func(r *http.Request) { r.Header.Set("Cookie", "browser=not-authority") },
		func(r *http.Request) { r.Header.Add("Authorization", "Bearer duplicate") },
		func(r *http.Request) { r.URL.RawQuery = "target=other" },
	} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, c.Initiation.Endpoint, strings.NewReader(`{}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer synthetic")
		change(r)
		w := httptest.NewRecorder()
		owner.InitiationHandler().ServeHTTP(w, r)
		if w.Code != http.StatusForbidden || w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("untrusted application request was not denied: %d", w.Code)
		}
	}
}

func TestOAuthProxyRemoteRequiresHTTPSAndNeverFollowsRedirects(t *testing.T) {
	_, c := oauthProxyProductionConfiguration(t)
	remoteConfig := reference.OAuthProxyRemoteConfiguration{
		Endpoint: "http://production.example/oauth2/proxy/start", TenantID: c.Start.Preview.TenantID,
		ProductionDeployment: c.Native.ProductionDeployment, Target: c.Start.Preview.Target,
		Provider: c.Start.Provider.Profile(), ClaimsProfile: c.Start.ClaimsProfile, ClaimsVersion: c.Start.ClaimsVersion,
		Clock: c.Clock, MaximumDuration: time.Second, HTTPClient: &http.Client{},
	}
	if owner, err := reference.NewOAuthProxyRemote(remoteConfig); err == nil || owner != nil {
		t.Fatal("insecure control endpoint accepted")
	}
	remoteConfig.Endpoint = "https://production.example/oauth2/proxy/start"
	remoteConfig.Provider.RedirectURI = "https://other.example/oauth2/callback/proxy"
	if owner, err := reference.NewOAuthProxyRemote(remoteConfig); err == nil || owner != nil {
		t.Fatal("provider callback outside the configured production origin accepted")
	}
	var zero reference.OAuthProxyRemote
	_, _, err := zero.Start(context.Background(), oauthproxy.InitiationRequest{})
	if !errors.Is(err, oauthproxy.InitiationInvalid) {
		t.Fatal("zero remote did not fail closed", err)
	}
}

func oauthProxyRemoteTLSClient(t *testing.T, server *httptest.Server) *http.Client {
	t.Helper()
	transport := server.Client().Transport.(*http.Transport).Clone()
	transport.TLSClientConfig.ServerName = "example.com"
	transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, server.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport}
}

func oauthProxyRemoteRequest(t *testing.T) oauthproxy.InitiationRequest {
	t.Helper()
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{
		Choice: session.PersistentSession, AbsoluteTTL: 37*time.Hour + 3*time.Nanosecond,
		IdleTTL: 71*time.Minute + 5*time.Nanosecond, RefreshAfter: 13*time.Minute + 7*time.Nanosecond, FreshFor: 29*time.Minute + 9*time.Nanosecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return oauthproxy.InitiationRequest{
		Credential: authentication.NewBearerCredential("synthetic-production-preview-invocation"),
		CommandID:  identity.CommandID("AAAAAAAAAAAAAAAAAAAABQ"), TransactionID: identity.PreAuthTransactionID("AAAAAAAAAAAAAAAAAAAABg"),
		RequestFingerprint: sha256.Sum256([]byte("synthetic-remote-original")), Remember: remember,
	}
}

func oauthProxyRemoteConfiguration(t *testing.T, client *http.Client) reference.OAuthProxyRemoteConfiguration {
	t.Helper()
	_, c := oauthProxyProductionConfiguration(t)
	return reference.OAuthProxyRemoteConfiguration{
		Endpoint: "https://production.example" + reference.OAuthProxyInitiationPath, TenantID: c.Start.Preview.TenantID,
		ProductionDeployment: c.Native.ProductionDeployment, Target: c.Start.Preview.Target,
		Provider: c.Start.Provider.Profile(), ClaimsProfile: c.Start.ClaimsProfile, ClaimsVersion: c.Start.ClaimsVersion,
		Clock: c.Clock, MaximumDuration: time.Second, HTTPClient: client,
	}
}

func TestOAuthProxyRemoteWithholdsRedirectAndAmbiguousResponse(t *testing.T) {
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusServiceUnavailable} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			calls := 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.URL.Path != reference.OAuthProxyInitiationPath || r.Host != "production.example" ||
					r.Header.Get("Authorization") != "Bearer synthetic-production-preview-invocation" || r.Header.Get("Cookie") != "" {
					t.Error("remote initiation changed the configured control request")
				}
				w.Header().Set("Location", "https://production.example/untrusted")
				w.WriteHeader(status)
			}))
			defer server.Close()
			client := oauthProxyRemoteTLSClient(t, server)
			client.Jar, _ = cookiejar.New(nil)
			origin, _ := url.Parse("https://production.example")
			client.Jar.SetCookies(origin, []*http.Cookie{{Name: "browser", Value: "synthetic-cookie"}})
			remote, err := reference.NewOAuthProxyRemote(oauthProxyRemoteConfiguration(t, client))
			if err != nil {
				t.Fatal(err)
			}
			authorization, binding, err := remote.Start(t.Context(), oauthProxyRemoteRequest(t))
			if !errors.Is(err, oauthproxy.InitiationUnavailable) || authorization.URL() != "" || binding != (oauth.ProxyOIDCEvidenceBinding{}) || calls != 1 {
				t.Fatal("redirect or uncertain response disclosed output or retried initiation", err, calls)
			}
		})
	}
}

func TestOAuthProxyRemotePreservesOriginalBindingAndRejectsOtherApplication(t *testing.T) {
	for _, mismatch := range []bool{false, true} {
		t.Run(map[bool]string{false: "original binding", true: "other recipient"}[mismatch], func(t *testing.T) {
			request := oauthProxyRemoteRequest(t)
			var config reference.OAuthProxyRemoteConfiguration
			state := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{41}, 32))
			nonce := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32))
			challenge := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{43}, 32))
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				remember, _ := request.Remember.Bindings()
				now := time.Now().UTC()
				binding := oauth.ProxyOIDCEvidenceBinding{
					TenantID: config.TenantID, CommandID: request.CommandID, TransactionID: request.TransactionID,
					RequestFingerprint: request.RequestFingerprint, StateDigest: sha256.Sum256([]byte(state)), PKCEChallengeDigest: sha256.Sum256([]byte(challenge)),
					ProductionDeployment: config.ProductionDeployment, PreviewDeployment: config.Target.Deployment,
					PreviewOrigin: config.Target.Origin, PreviewRedirect: config.Target.Redirect, Recipient: config.Target.Recipient,
					ProviderID: config.Provider.ID, ProviderVersion: config.Provider.Version, Issuer: config.Provider.Issuer, ClientID: config.Provider.ClientID,
					ClaimsProfile: config.ClaimsProfile, ClaimsVersion: config.ClaimsVersion, IssuedAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute),
				}
				if mismatch {
					binding.Recipient = "other-application"
				}
				type projectedBinding oauth.ProxyOIDCEvidenceBinding
				wire, err := json.Marshal(struct {
					Version                 uint8
					State, Nonce, Challenge string
					projectedBinding
					Remember session.RememberPolicySpec
				}{1, state, nonce, challenge, projectedBinding(binding), remember})
				if err != nil {
					t.Error(err)
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(wire)
			}))
			defer server.Close()
			config = oauthProxyRemoteConfiguration(t, oauthProxyRemoteTLSClient(t, server))
			remote, err := reference.NewOAuthProxyRemote(config)
			if err != nil {
				t.Fatal(err)
			}
			authorization, binding, err := remote.Start(t.Context(), request)
			if mismatch {
				if !errors.Is(err, oauthproxy.InitiationDenied) || authorization.URL() != "" || binding != (oauth.ProxyOIDCEvidenceBinding{}) {
					t.Fatal("a different preview application received authorization", err)
				}
				return
			}
			if err != nil || binding.Remember != request.Remember || binding.CommandID != request.CommandID || binding.TransactionID != request.TransactionID || binding.RequestFingerprint != request.RequestFingerprint {
				t.Fatal("the remote changed the original binding or remember policy", err)
			}
			parsed, err := url.Parse(authorization.URL())
			if err != nil || parsed.Query().Get("state") != state || parsed.Query().Get("nonce") != nonce || parsed.Query().Get("code_challenge") != challenge || parsed.Query().Get("redirect_uri") != config.Provider.RedirectURI {
				t.Fatal("the remote changed the configured provider authorization", err)
			}
		})
	}
}
