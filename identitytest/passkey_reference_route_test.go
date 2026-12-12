package identitytest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPasskeyReferenceRoutePreservesPhysicalTargetAndExactRPAuthority(t *testing.T) {
	const endpoint = "https://127.0.0.1:8443"
	for _, rpOrigin := range []string{"https://identity.example", "https://identity.example:9443", "https://xn--bcher-kva.example", "https://id-1.identity.example:1", "https://identity.example:65535"} {
		t.Run(rpOrigin, func(t *testing.T) {
			client := passkeyReferenceRouteTestClient()
			jar := &passkeyReferenceRouteTestJar{}
			client.Jar = jar
			originalTLS := client.Transport.(*http.Transport).TLSClientConfig
			route, transport, err := newPasskeyReferenceRoute(client, endpoint, rpOrigin)
			if err != nil || transport != client.Transport || route.endpoint.String() != endpoint || route.origin != rpOrigin || route.authority != strings.TrimPrefix(rpOrigin, "https://") {
				t.Fatal("routing changed physical TLS target or exact configured DNS RP")
			}
			fixture := adminRevokeAllTestFixture(t, endpoint, "__Host-identity", false)
			physical, _ := url.Parse(endpoint)
			cookie, err := originalRefreshCookie(*fixture, physical)
			if err != nil {
				t.Fatal("original physical session fixture was not usable")
			}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint+"/v1/passkey/delete", strings.NewReader(`{"phase":"options"}`))
			if err != nil {
				t.Fatal("could not construct inert native request")
			}
			request.AddCookie(&cookie)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-CSRF-Token", adminRevokeAllTestProof)
			request.Header.Set("Idempotency-Key", "m39-reference-route-original")
			request.GetBody = nil
			originalURL, originalBody := request.URL, request.Body
			originalHeader := request.Header.Clone()
			if err := route.apply(request); err != nil {
				t.Fatal("explicit verified listener/DNS RP route was rejected")
			}
			originalHeader.Set("Origin", rpOrigin)
			if request.URL != originalURL || request.URL.String() != endpoint+"/v1/passkey/delete" || request.Host != route.authority || request.Body != originalBody || request.GetBody != nil || !reflect.DeepEqual(request.Header, originalHeader) {
				t.Fatal("routing altered more than new request Host and Origin")
			}
			var calls int
			injected := &http.Client{Transport: passkeyReferenceRouteTestTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL != originalURL || r.URL.Host != physical.Host || r.URL.Scheme != "https" || r.Host != route.authority || r.Header.Get("Origin") != rpOrigin {
					t.Error("routing changed the physical target when passing HTTP authority")
				}
				gotCookie, cookieErr := r.Cookie(cookie.Name)
				if cookieErr != nil || gotCookie.Value != cookie.Value || len(r.Cookies()) != 1 {
					t.Error("routing changed original ordinary cookie custody")
				}
				_ = r.Body.Close()
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("inert")), Request: r}, nil
			})}
			response, err := injected.Do(request)
			if err != nil || response == nil || response.Request.URL != originalURL || response.Request.URL.String() != endpoint+"/v1/passkey/delete" || calls != 1 {
				t.Fatal("routing rewrote original response URL or performed additional IO")
			}
			_ = response.Body.Close()
			stillOriginal, err := originalRefreshCookie(*fixture, physical)
			if err != nil || !reflect.DeepEqual(stillOriginal, cookie) || client.Transport != transport || transport.TLSClientConfig != originalTLS || originalTLS.ServerName != "" || originalTLS.InsecureSkipVerify || client.Jar != jar || jar.reads != 0 || jar.writes != 0 {
				t.Fatal("routing modified session origin, TLS verification, client or jar")
			}
			virtual, _ := url.Parse(rpOrigin)
			if _, err := originalRefreshCookie(*fixture, virtual); err == nil {
				t.Fatal("routing aliased the original adopted session origin to the RP")
			}
		})
	}
}

func TestPasskeyReferenceRouteRejectsNoncanonicalOrProhibitedRPOrigins(t *testing.T) {
	for _, origin := range []string{
		"", "http://identity.example", "HTTPS://identity.example", "//identity.example", "identity.example",
		"https://127.0.0.1", "https://127.0.0.1:8443", "https://[::1]:8443", "https://127.1", "https://2130706433",
		"https://Identity.example", "https://identity.example.", "https://identity..example", "https://.identity.example",
		"https://-identity.example", "https://identity-.example", "https://identity_example", "https://bücher.example", "https://*.identity.example",
		"https://private@identity.example", "https://user:private@identity.example", "https://identity.example/", "https://identity.example/path",
		"https://identity.example?", "https://identity.example?private=value", "https://identity.example#", "https://identity.example#private",
		"https://identity.example:", "https://identity.example:0", "https://identity.example:443", "https://identity.example:0443", "https://identity.example:09443", "https://identity.example:65536", "https://identity.example:+9443",
		"https://identity.example\n", "https://identity.example\t", "https://identity.example\x7f", " https://identity.example", "https://identity.example ", "https://identity.example%00", "https://identity.example\\private",
		"https://" + strings.Repeat("a", 64) + ".example", "https://" + strings.Repeat("a", 257),
	} {
		t.Run(origin, func(t *testing.T) {
			route, transport, err := newPasskeyReferenceRoute(passkeyReferenceRouteTestClient(), "https://127.0.0.1:8443", origin)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || transport != nil || route != (passkeyReferenceRoute{}) || strings.Contains(err.Error(), "private") {
				t.Fatal("routing accepted prohibited RP authority or disclosed its contents")
			}
		})
	}
}

func TestPasskeyReferenceRouteRetainsVerifiedLoopbackClientPolicy(t *testing.T) {
	for _, test := range []struct {
		name     string
		endpoint string
		change   func(*http.Client)
	}{
		{name: "physical DNS alias", endpoint: "https://identity.example:8443"},
		{name: "physical HTTP", endpoint: "http://127.0.0.1:8443"},
		{name: "physical path", endpoint: "https://127.0.0.1:8443/"},
		{name: "physical query", endpoint: "https://127.0.0.1:8443?private=1"},
		{name: "physical noncanonical port", endpoint: "https://127.0.0.1:08443"},
		{name: "nil transport", change: func(c *http.Client) { c.Transport = nil }},
		{name: "custom transport", change: func(c *http.Client) { c.Transport = passkeyReferenceRouteTestTransport(nil) }},
		{name: "unverified TLS", change: func(c *http.Client) { c.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true }},
		{name: "missing roots", change: func(c *http.Client) { c.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil }},
		{name: "virtual TLS target", change: func(c *http.Client) { c.Transport.(*http.Transport).TLSClientConfig.ServerName = "identity.example" }},
		{name: "ambient proxy", change: func(c *http.Client) { c.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment }},
		{name: "custom dial", change: func(c *http.Client) {
			c.Transport.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) {
				t.Error("routing attempted a custom dial")
				return nil, errors.New("private-dial")
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := passkeyReferenceRouteTestClient()
			endpoint := test.endpoint
			if endpoint == "" {
				endpoint = "https://127.0.0.1:8443"
			}
			if test.change != nil {
				test.change(client)
			}
			route, transport, err := newPasskeyReferenceRoute(client, endpoint, "https://identity.example")
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || transport != nil || route != (passkeyReferenceRoute{}) || strings.Contains(err.Error(), "private") {
				t.Fatal("routing relaxed the existing verified loopback transport profile")
			}
		})
	}
	if _, transport, err := newPasskeyReferenceRoute(nil, "https://127.0.0.1:8443", "https://identity.example"); transport != nil || err == nil {
		t.Fatal("routing accepted missing client")
	}
}

func TestPasskeyReferenceRouteRejectsChangedPhysicalRequestWithoutMutation(t *testing.T) {
	route, _, err := newPasskeyReferenceRoute(passkeyReferenceRouteTestClient(), "https://127.0.0.1:8443", "https://identity.example")
	if err != nil {
		t.Fatal("valid explicit route was rejected")
	}
	for _, address := range []string{"http://127.0.0.1:8443/v1/passkey/delete", "https://127.0.0.1:8444/v1/passkey/delete", "https://identity.example/v1/passkey/delete", "https://private@127.0.0.1:8443/v1/passkey/delete", "https://127.0.0.1:8443/v1/passkey/delete#private"} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, address, nil)
		if err != nil {
			t.Fatal("could not construct inert mismatched request")
		}
		request.Header.Set("Origin", "original-private-origin")
		originalURL, originalHost, originalHeader := request.URL, request.Host, request.Header.Clone()
		if err := route.apply(request); err == nil || strings.Contains(err.Error(), "private") || request.URL != originalURL || request.Host != originalHost || !reflect.DeepEqual(request.Header, originalHeader) {
			t.Fatal("routing accepted another physical target or changed rejected request")
		}
	}
	if route.apply(nil) == nil || route.apply(&http.Request{}) == nil || (passkeyReferenceRoute{}).apply(&http.Request{URL: &url.URL{Scheme: "https", Host: "127.0.0.1:8443"}}) == nil {
		t.Fatal("routing accepted missing request, URL or uninitialized route")
	}
	request := &http.Request{URL: &url.URL{Scheme: "https", Host: "127.0.0.1:8443", Path: "/v1/passkey/update"}}
	if err := route.apply(request); err != nil || request.Host != "identity.example" || request.Header.Get("Origin") != "https://identity.example" || request.URL.String() != "https://127.0.0.1:8443/v1/passkey/update" {
		t.Fatal("routing failed to initialize only new request authority headers")
	}
}

func passkeyReferenceRouteTestClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}
}

type passkeyReferenceRouteTestTransport func(*http.Request) (*http.Response, error)

func (f passkeyReferenceRouteTestTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

type passkeyReferenceRouteTestJar struct{ reads, writes int }

func (jar *passkeyReferenceRouteTestJar) Cookies(*url.URL) []*http.Cookie {
	jar.reads++
	return nil
}

func (jar *passkeyReferenceRouteTestJar) SetCookies(*url.URL, []*http.Cookie) { jar.writes++ }
