package providers_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/providers"
)

const auth0TestDomain = "controlled-fixture.eu.auth0.com"
const auth0TestIssuer = "https://" + auth0TestDomain + "/"

// This is synthetic conditional metadata, not a document retrieved from Auth0.
func auth0Metadata() []byte {
	return []byte(`{"issuer":"https://controlled-fixture.eu.auth0.com/","authorization_endpoint":"https://controlled-fixture.eu.auth0.com/authorize","token_endpoint":"https://controlled-fixture.eu.auth0.com/oauth/token","userinfo_endpoint":"https://controlled-fixture.eu.auth0.com/userinfo","jwks_uri":"https://controlled-fixture.eu.auth0.com/.well-known/jwks.json","response_types_supported":["code"],"response_modes_supported":["query"],"grant_types_supported":["authorization_code"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256"],"token_endpoint_auth_methods_supported":["client_secret_basic"],"code_challenge_methods_supported":["S256"],"scopes_supported":["openid","profile","email"],"authorization_response_iss_parameter_supported":true}`)
}

func auth0Config(t *testing.T) providers.Auth0Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	g := googleConfig(key)
	metadata := auth0Metadata()
	return providers.Auth0Config{Version: g.Version, Domain: auth0TestDomain, Issuer: auth0TestIssuer, ClientID: g.ClientID, ClientSecret: g.ClientSecret, RedirectURI: "https://application.example/auth0/callback", Metadata: metadata, MetadataSHA256: sha256.Sum256(metadata), KeySet: g.KeySet, Clock: g.Clock, Timeout: g.Timeout}
}

func TestAuth0PinnedHostedProfileAndAuthorization(t *testing.T) {
	c := auth0Config(t)
	p, err := providers.NewAuth0(c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var existing oauth.Provider = p
	profile := existing.Profile()
	if profile.ID != "auth0" || profile.Issuer != auth0TestIssuer || profile.AuthorizationEndpoint != auth0TestIssuer+"authorize" || profile.TokenEndpoint != auth0TestIssuer+"oauth/token" || profile.ClientAuthentication != oauth.ClientSecretBasic || profile.ResponseMode != "query" || profile.PKCEMethod != "S256" || !profile.NonceRequired || profile.GoogleAccounts || !slices.Equal(profile.Scopes, []string{"openid", "profile", "email"}) || !slices.Equal(profile.Algorithms, []string{"RS256"}) {
		t.Fatal("Auth0 profile widened the selected hosted-tenant contract")
	}
	state := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	verifier, err := oauth.NewPKCEVerifier([]byte(strings.Repeat("v", 64)))
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Destroy()
	request, err := p.Authorization(t.Context(), oauth.AuthorizationParameters{State: state, Nonce: state, PKCEChallenge: verifier.Challenge()})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(request.URL())
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme+"://"+u.Host+u.Path != profile.AuthorizationEndpoint || len(q) != 9 || q.Get("scope") != "openid profile email" || q.Get("response_type") != "code" || q.Get("response_mode") != "query" || q.Get("client_id") != c.ClientID || q.Get("redirect_uri") != c.RedirectURI || q.Get("state") != state || q.Get("nonce") != state || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") != verifier.Challenge() {
		t.Fatal("authorization escaped the fixed code/query/S256/nonce selection")
	}
	c.Metadata[0], c.ClientSecret[0] = 'x', 'x'
	profile.Scopes[0], profile.Algorithms[0] = "offline_access", "none"
	if p.Profile().Issuer != auth0TestIssuer || p.Profile().Scopes[0] != "openid" || p.Profile().Algorithms[0] != "RS256" {
		t.Fatal("caller mutated constructed provider facts")
	}
	registry, err := oauth.NewProviderRegistry(p)
	if err != nil {
		t.Fatal(err)
	}
	if selected, found := registry.Lookup("auth0"); !found || selected != p {
		t.Fatal("native registry lost the selected owner")
	}
	if _, found := registry.Lookup("Auth0"); found {
		t.Fatal("unselected alias acquired provider authority")
	}
}

func TestAuth0RejectsUnsupportedMetadataAndEndpointSubstitution(t *testing.T) {
	base := auth0Config(t)
	for name, mutate := range map[string]func(map[string]any){
		"foreign issuer":           func(m map[string]any) { m["issuer"] = "https://other.auth0.com/" },
		"no issuer slash":          func(m map[string]any) { m["issuer"] = strings.TrimSuffix(auth0TestIssuer, "/") },
		"HTTP token":               func(m map[string]any) { m["token_endpoint"] = "http://" + auth0TestDomain + "/oauth/token" },
		"foreign tenant":           func(m map[string]any) { m["token_endpoint"] = "https://other.auth0.com/oauth/token" },
		"alternate authorize path": func(m map[string]any) { m["authorization_endpoint"] = auth0TestIssuer + "other" },
		"alternate token path":     func(m map[string]any) { m["token_endpoint"] = auth0TestIssuer + "token" },
		"query endpoint":           func(m map[string]any) { m["token_endpoint"] = auth0TestIssuer + "oauth/token?tenant=other" },
		"missing userinfo":         func(m map[string]any) { delete(m, "userinfo_endpoint") },
		"foreign userinfo":         func(m map[string]any) { m["userinfo_endpoint"] = "https://other.auth0.com/userinfo" },
		"missing JWKS":             func(m map[string]any) { delete(m, "jwks_uri") },
		"alternate JWKS":           func(m map[string]any) { m["jwks_uri"] = auth0TestIssuer + "keys" },
		"no S256":                  func(m map[string]any) { m["code_challenge_methods_supported"] = []string{"plain"} },
		"no basic":                 func(m map[string]any) { m["token_endpoint_auth_methods_supported"] = []string{"client_secret_post"} },
		"no code":                  func(m map[string]any) { m["response_types_supported"] = []string{"id_token"} },
		"no code grant":            func(m map[string]any) { m["grant_types_supported"] = []string{"refresh_token"} },
		"no query":                 func(m map[string]any) { m["response_modes_supported"] = []string{"form_post"} },
		"no RS256":                 func(m map[string]any) { m["id_token_signing_alg_values_supported"] = []string{"HS256"} },
		"no public subject":        func(m map[string]any) { m["subject_types_supported"] = []string{"pairwise"} },
		"issuer not advertised":    func(m map[string]any) { delete(m, "authorization_response_iss_parameter_supported") },
		"issuer false":             func(m map[string]any) { m["authorization_response_iss_parameter_supported"] = false },
		"issuer string":            func(m map[string]any) { m["authorization_response_iss_parameter_supported"] = "true" },
		"missing scope":            func(m map[string]any) { m["scopes_supported"] = []string{"openid"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			var m map[string]any
			if err := json.Unmarshal(c.Metadata, &m); err != nil {
				t.Fatal(err)
			}
			mutate(m)
			c.Metadata, _ = json.Marshal(m)
			c.MetadataSHA256 = sha256.Sum256(c.Metadata)
			requireAuth0ConfigurationDenied(t, c)
		})
	}
}

func requireAuth0ConfigurationDenied(t *testing.T, c providers.Auth0Config) {
	t.Helper()
	p, err := providers.NewAuth0(c)
	if p != nil {
		p.Close()
	}
	if p != nil || !errors.Is(err, providers.ErrAuth0Configuration) {
		t.Fatal("invalid Auth0 configuration was admitted", err)
	}
}

func TestAuth0MalformedAmbiguousAndUnpinnedMetadata(t *testing.T) {
	c := auth0Config(t)
	valid := string(auth0Metadata())
	for name, raw := range map[string]string{
		"duplicate issuer":  strings.TrimSuffix(valid, "}") + `,"issuer":"` + auth0TestIssuer + `"}`,
		"escaped duplicate": strings.TrimSuffix(valid, "}") + `,"\u0069ssuer":"` + auth0TestIssuer + `"}`,
		"array root":        "[]", "null": "null", "truncated": "{", "trailing": valid + "{}",
		"oversized": strings.Repeat(" ", 65537), "invalid UTF8": valid + string([]byte{255}),
		"duplicate capability": strings.Replace(valid, `["S256"]`, `["S256","S256"]`, 1),
		"null capability":      strings.Replace(valid, `["S256"]`, `[null]`, 1),
		"encoded path":         strings.ReplaceAll(valid, "/oauth/token", "/%6fauth/token"),
		"traversal":            strings.ReplaceAll(valid, "/oauth/token", "/../oauth/token"),
	} {
		t.Run(name, func(t *testing.T) {
			c := c
			c.Metadata = []byte(raw)
			c.MetadataSHA256 = sha256.Sum256(c.Metadata)
			requireAuth0ConfigurationDenied(t, c)
		})
	}
	c.MetadataSHA256[0] ^= 1
	requireAuth0ConfigurationDenied(t, c)
}

func TestAuth0HostedTenantConfigurationClosedScopesAndRedaction(t *testing.T) {
	base := auth0Config(t)
	for name, change := range map[string]func(*providers.Auth0Config){
		"missing domain":       func(c *providers.Auth0Config) { c.Domain = "" },
		"custom domain":        func(c *providers.Auth0Config) { c.Domain = "login.example.com" },
		"suffix confusion":     func(c *providers.Auth0Config) { c.Domain += ".example.com" },
		"empty tenant":         func(c *providers.Auth0Config) { c.Domain = "auth0.com" },
		"upper case":           func(c *providers.Auth0Config) { c.Domain = "Tenant.auth0.com" },
		"empty label":          func(c *providers.Auth0Config) { c.Domain = "tenant..auth0.com" },
		"leading hyphen":       func(c *providers.Auth0Config) { c.Domain = "-tenant.auth0.com" },
		"port":                 func(c *providers.Auth0Config) { c.Domain += ":443" },
		"scheme":               func(c *providers.Auth0Config) { c.Domain = "https://" + c.Domain },
		"userinfo":             func(c *providers.Auth0Config) { c.Domain = "other@" + c.Domain },
		"path":                 func(c *providers.Auth0Config) { c.Domain += "/tenant" },
		"trailing dot":         func(c *providers.Auth0Config) { c.Domain += "." },
		"issuer missing slash": func(c *providers.Auth0Config) { c.Issuer = strings.TrimSuffix(c.Issuer, "/") },
		"issuer alias":         func(c *providers.Auth0Config) { c.Issuer = "https://other.auth0.com/" },
		"empty scopes":         func(c *providers.Auth0Config) { c.Scopes = []string{} },
		"missing openid":       func(c *providers.Auth0Config) { c.Scopes = []string{"email"} },
		"unlisted scope":       func(c *providers.Auth0Config) { c.Scopes = []string{"openid", "offline_access"} },
		"duplicate scope":      func(c *providers.Auth0Config) { c.Scopes = []string{"openid", "openid"} },
		"no key":               func(c *providers.Auth0Config) { c.KeySet = nil },
		"no client":            func(c *providers.Auth0Config) { c.ClientID = "" },
		"no secret":            func(c *providers.Auth0Config) { c.ClientSecret = nil },
		"zero version":         func(c *providers.Auth0Config) { c.Version = 0 },
		"HTTP callback":        func(c *providers.Auth0Config) { c.RedirectURI = "http://application.example/callback" },
		"zero pin":             func(c *providers.Auth0Config) { c.MetadataSHA256 = [32]byte{} },
		"unbounded timeout":    func(c *providers.Auth0Config) { c.Timeout = time.Hour },
	} {
		t.Run(name, func(t *testing.T) {
			c := base
			change(&c)
			if c.Domain != base.Domain {
				c.Issuer = "https://" + c.Domain + "/"
				c.Metadata = []byte(strings.ReplaceAll(string(base.Metadata), base.Domain, c.Domain))
				c.MetadataSHA256 = sha256.Sum256(c.Metadata)
			}
			requireAuth0ConfigurationDenied(t, c)
		})
	}
	c := base
	c.Scopes = []string{"openid"}
	p, err := providers.NewAuth0(c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	c.Scopes[0] = "offline_access"
	if !slices.Equal(p.Profile().Scopes, []string{"openid"}) {
		t.Fatal("borrowed caller scopes")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		text := fmt.Sprintf(format, struct{ Config *providers.Auth0Config }{&c})
		if strings.Contains(text, string(c.ClientSecret)) || strings.Contains(text, c.Domain) {
			t.Fatal("configuration diagnostics disclosed sensitive inputs")
		}
		ownerText := fmt.Sprintf(format, struct{ Provider *providers.Auth0Provider }{p})
		if strings.Contains(ownerText, string(c.ClientSecret)) || strings.Contains(ownerText, c.Domain) {
			t.Fatal("provider diagnostics disclosed retained configuration")
		}
	}
	if _, err := json.Marshal(c); err == nil {
		t.Fatal("implicit configuration JSON allowed")
	}
	if _, err := c.MarshalText(); err == nil {
		t.Fatal("implicit configuration text allowed")
	}
	if _, err := json.Marshal(p); err == nil {
		t.Fatal("implicit owner JSON allowed")
	}
	if _, err := p.MarshalText(); err == nil {
		t.Fatal("implicit owner text allowed")
	}
}

func TestAuth0ZeroAndNilOwnersFailClosed(t *testing.T) {
	var zero providers.Auth0Provider
	var missing *providers.Auth0Provider
	for _, p := range []*providers.Auth0Provider{&zero, missing} {
		if p.ID() != "" || p.Profile().Version != 0 {
			t.Fatal("zero owner advertised a provider")
		}
		if request, err := p.Authorization(t.Context(), oauth.AuthorizationParameters{}); err == nil || request.URL() != "" {
			t.Fatal("zero owner authorized a flow")
		}
		if result, err := p.Exchange(t.Context(), identity.OAuthCallbackInput{}, oauth.PKCEVerifier{}, ""); err == nil || result.Identity.Subject() != "" {
			result.Tokens.Destroy()
			t.Fatal("zero owner exchanged a proof")
		}
		if catalog, err := providers.NewCatalog(providerListConfig(p)); catalog != nil || err == nil {
			t.Fatal("zero owner entered catalog")
		}
		p.Close()
	}
}

func TestAuth0CloseAndCancellationRemainOwnedByExistingOAuthProvider(t *testing.T) {
	p, err := providers.NewAuth0(auth0Config(t))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	state := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	parameters := oauth.AuthorizationParameters{State: state, Nonce: state, PKCEChallenge: state}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if request, err := p.Authorization(ctx, parameters); err == nil || request.URL() != "" {
		t.Fatal("canceled authorization was admitted")
	}
	p.Close()
	p.Close()
	if request, err := p.Authorization(t.Context(), parameters); err == nil || request.URL() != "" {
		t.Fatal("closed owner authorized another flow")
	}
}

func auth0TLS(t *testing.T, handler http.Handler) *http.Client {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{auth0TestDomain}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != auth0TestDomain+":443" {
			return nil, errors.New("unexpected synthetic provider host")
		}
		return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
	}}}
	t.Cleanup(client.CloseIdleConnections)
	return client
}

func TestAuth0SignedProofThroughPinnedTLSProfile(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"valid", "wrong issuer", "missing issuer slash", "wrong audience", "wrong azp", "missing multi audience azp", "wrong nonce", "wrong signature", "expired", "empty subject", "scope escalation"} {
		t.Run(scenario, func(t *testing.T) {
			state := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			claims := map[string]any{"iss": auth0TestIssuer, "sub": "auth0|controlled-subject", "aud": "registered-client", "azp": "registered-client", "nonce": state, "iat": googleNow.Unix(), "exp": googleNow.Add(time.Minute).Unix()}
			signing, scope := key, "openid profile email"
			switch scenario {
			case "wrong issuer":
				claims["iss"] = "https://other.auth0.com/"
			case "missing issuer slash":
				claims["iss"] = strings.TrimSuffix(auth0TestIssuer, "/")
			case "wrong audience":
				claims["aud"] = "other-client"
			case "wrong azp":
				claims["azp"] = "other-client"
			case "missing multi audience azp":
				claims["aud"] = []string{"registered-client", "other-client"}
				delete(claims, "azp")
			case "wrong nonce":
				claims["nonce"] = strings.Repeat("n", 43)
			case "wrong signature":
				signing = wrong
			case "expired":
				claims["exp"] = googleNow.Add(-time.Hour).Unix()
			case "empty subject":
				claims["sub"] = ""
			case "scope escalation":
				scope += " offline_access"
			}
			original := googleSignedToken(t, signing, claims)
			var calls atomic.Int32
			client := auth0TLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				user, password, basic := r.BasicAuth()
				if r.TLS == nil || r.Host != auth0TestDomain || r.URL.Path != "/oauth/token" || r.URL.RawQuery != "" || r.Method != http.MethodPost || !basic || user != "registered-client" || password != "configured-secret" || r.ParseForm() != nil || len(r.PostForm) != 4 || r.PostForm.Get("client_secret") != "" || r.PostForm.Get("client_id") != "" || r.PostForm.Get("code") != "original-code" || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != "https://application.example/auth0/callback" || r.PostForm.Get("code_verifier") != strings.Repeat("v", 64) {
					t.Error("token exchange escaped pinned Basic/code/S256 contract")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "synthetic-access", "id_token": original, "token_type": "Bearer", "expires_in": 300, "scope": scope})
			}))
			c := auth0Config(t)
			c.KeySet, c.HTTPClient = googleConfig(key).KeySet, client
			p, err := providers.NewAuth0(c)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			clear(c.ClientSecret)
			if calls.Load() != 0 {
				t.Fatal("construction performed network IO")
			}
			callback, err := oauth.ParseQueryCallback(t.Context(), (url.Values{"code": {"original-code"}, "state": {state}, "iss": {auth0TestIssuer}}).Encode(), p.Profile())
			if err != nil {
				t.Fatal(err)
			}
			defer callback.Destroy()
			input, ok := callback.Input()
			if !ok {
				t.Fatal("parsed success callback lost its code input")
			}
			verifier, err := oauth.NewPKCEVerifier([]byte(strings.Repeat("v", 64)))
			if err != nil {
				t.Fatal(err)
			}
			defer verifier.Destroy()
			out, err := p.Exchange(t.Context(), input, verifier, state)
			defer out.Tokens.Destroy()
			if scenario == "valid" {
				if err != nil || calls.Load() != 1 || out.Identity.Issuer() != auth0TestIssuer || out.Identity.Subject() != "auth0|controlled-subject" || !slices.Equal(out.Tokens.GrantedScopes(), []string{"openid", "profile", "email"}) {
					t.Fatal("valid original proof lost exact tenant identity", err)
				}
			} else if err == nil || out.Identity.Subject() != "" {
				t.Fatal("invalid original proof was admitted")
			}
		})
	}
}

func TestAuth0CallbackRequiresExactIssuerOnSuccessAndDenial(t *testing.T) {
	p, err := providers.NewAuth0(auth0Config(t))
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	state := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, member := range []string{"code=original-code", "error=access_denied"} {
		base := member + "&state=" + state
		for _, suffix := range []string{"", "&iss=", "&iss=" + url.QueryEscape(strings.TrimSuffix(auth0TestIssuer, "/")), "&iss=https%3A%2F%2Fother.auth0.com%2F", "&iss=" + url.QueryEscape(auth0TestIssuer) + "&iss=" + url.QueryEscape(auth0TestIssuer)} {
			callback, err := oauth.ParseQueryCallback(t.Context(), base+suffix, p.Profile())
			callback.Destroy()
			if err == nil {
				t.Fatal("missing, alias, foreign or duplicate callback issuer admitted")
			}
		}
		callback, err := oauth.ParseQueryCallback(t.Context(), base+"&iss="+url.QueryEscape(auth0TestIssuer), p.Profile())
		callback.Destroy()
		if err != nil {
			t.Fatal("exact issuer callback rejected", err)
		}
	}
}

func TestAuth0CatalogOnlyProjectsSelectedBrowserMode(t *testing.T) {
	c := auth0Config(t)
	p, err := providers.NewAuth0(c)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	catalog, err := providers.NewCatalog(providerListConfig(p))
	if err != nil {
		t.Fatal(err)
	}
	result, err := catalog.ProviderList(t.Context(), providers.ProviderListRequest{Limit: providerListLimit(t, 1)})
	if err != nil {
		t.Fatal(err)
	}
	items := result.Page.Providers()
	if len(items) != 1 || items[0].ID() != "auth0" || items[0].DisplayName() != "Auth0" || !slices.Equal(items[0].SupportedModes(), []providers.ProviderMode{providers.AuthorizationCodeMode}) || result.NextCursor.String() != "" {
		t.Fatal("catalog widened Auth0 browser capabilities")
	}
	wire, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{c.Domain, c.ClientID, string(c.ClientSecret), "https://", "openid", "Metadata", "TokenEndpoint"} {
		if strings.Contains(string(wire), private) {
			t.Fatal("catalog exposed sensitive profile input")
		}
	}
	if catalog, err := providers.NewCatalog(providerListConfig(unselectedProvider{p})); catalog != nil || err == nil {
		t.Fatal("wrapped provider inherited Auth0 support")
	}
	for name, change := range map[string]func(*oauth.OIDCConfig){
		"identical unpinned facts": func(c *oauth.OIDCConfig) {},
		"foreign issuer":           func(c *oauth.OIDCConfig) { c.Issuer = "https://other.example/" },
		"foreign endpoint":         func(c *oauth.OIDCConfig) { c.TokenEndpoint = "https://other.auth0.com/oauth/token" },
		"wrong path":               func(c *oauth.OIDCConfig) { c.AuthorizationEndpoint = auth0TestIssuer + "other" },
		"wrong auth":               func(c *oauth.OIDCConfig) { c.ClientAuthentication = oauth.ClientSecretPost },
		"scope escalation":         func(c *oauth.OIDCConfig) { c.Scopes = []string{"openid", "offline_access"} },
		"algorithm mismatch":       func(c *oauth.OIDCConfig) { c.Algorithms = []string{"ES256"} },
	} {
		t.Run(name, func(t *testing.T) {
			generic := oauth.OIDCConfig{ID: "auth0", Version: 1, Issuer: auth0TestIssuer, AuthorizationEndpoint: auth0TestIssuer + "authorize", TokenEndpoint: auth0TestIssuer + "oauth/token", ClientID: c.ClientID, ClientSecret: c.ClientSecret, RedirectURI: c.RedirectURI, ClientAuthentication: oauth.ClientSecretBasic, Scopes: []string{"openid", "profile", "email"}, Algorithms: []string{"RS256"}, KeySet: c.KeySet}
			change(&generic)
			owner, err := oauth.NewOIDCProvider(generic)
			if err != nil {
				t.Fatal(err)
			}
			defer owner.Close()
			if catalog, err := providers.NewCatalog(providerListConfig(owner)); catalog != nil || err == nil {
				t.Fatal("mismatched generic owner inherited Auth0 support")
			}
		})
	}
}

func FuzzAuth0PinnedMetadata(f *testing.F) {
	f.Add(auth0Metadata())
	f.Add([]byte(`{"issuer":"first","issuer":"second"}`))
	f.Add([]byte("null"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		c := providers.Auth0Config{Domain: auth0TestDomain, Issuer: auth0TestIssuer, Metadata: raw, MetadataSHA256: sha256.Sum256(raw)}
		p, err := providers.NewAuth0(c)
		if p != nil {
			p.Close()
			t.Fatal("incomplete configuration created provider")
		}
		if !errors.Is(err, providers.ErrAuth0Configuration) {
			t.Fatal("unstable metadata rejection")
		}
	})
}
