package oauthhttp

import (
	"crypto/tls"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

// A landing request whose absolute form names another scheme or host is
// refused even when its Host header, TLS and path match the endpoint.
func TestW3DProxyHandoffLandingRefusesForeignAbsoluteForm(t *testing.T) {
	endpoint, err := proxyHandoffEndpoint("https://preview.example/complete")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		u    url.URL
		want bool
	}{
		{"origin form", url.URL{Path: "/complete"}, true},
		{"same absolute form", url.URL{Scheme: "https", Host: "preview.example", Path: "/complete"}, true},
		{"http absolute form", url.URL{Scheme: "http", Host: "preview.example", Path: "/complete"}, false},
		{"foreign absolute host", url.URL{Scheme: "https", Host: "other.example", Path: "/complete"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := tc.u
			r := &http.Request{Method: http.MethodGet, URL: &u, Host: "preview.example", TLS: &tls.ConnectionState{}, Header: http.Header{}, Body: http.NoBody}
			if got := proxyHandoffLandingRequest(r, endpoint); got != tc.want {
				t.Fatalf("landing admission %v, want %v", got, tc.want)
			}
		})
	}
}

// Each endpoint clause refuses on its own: a label byte outside [a-z0-9-]
// and an empty port after the colon.
func TestW3DProxyHandoffEndpointIsolatesLabelAndPortClauses(t *testing.T) {
	for raw, valid := range map[string]bool{
		"https://a-b.example/complete":      true,
		"https://a_b.example/complete":      false,
		"https://preview.example:8443/p":    true,
		"https://preview.example:/complete": false,
	} {
		t.Run(raw, func(t *testing.T) {
			endpoint, err := proxyHandoffEndpoint(raw)
			if valid != (err == nil) || valid != (endpoint != nil) {
				t.Fatalf("endpoint %q admitted=%v, want %v", raw, err == nil, valid)
			}
			if !valid && err != identityhttp.ErrInvalidInput {
				t.Fatal("refusal was not invalid input", err)
			}
		})
	}
}

// The rendered page is bounded: a target origin that would push it past
// popupPageLimit renders nothing and reports unavailable.
func TestW3DPopupPageRefusesAnOversizedPage(t *testing.T) {
	channel := oauth.PopupChannel(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	for name, origin := range map[string]string{"bounded": "https://app.example", "oversized": "https://" + strings.Repeat("a", popupPageLimit)} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			err := renderPopupPage(w, oauth.PopupCallbackResult{Channel: channel, Result: "c2VhbGVk", TargetOrigin: origin})
			if name == "bounded" {
				if err != nil || w.Code != http.StatusOK || w.Body.Len() == 0 || w.Body.Len() > popupPageLimit {
					t.Fatal("bounded page was not rendered", err)
				}
				return
			}
			if err != identityhttp.ErrUnavailable || w.Body.Len() != 0 || len(w.Header()) != 0 {
				t.Fatal("oversized page escaped its bound", err, w.Body.Len())
			}
		})
	}
}

func w3dStartProfile(nonce bool) oauth.ProviderProfile {
	return oauth.ProviderProfile{ID: "configured", ClientID: "client", AuthorizationEndpoint: "https://issuer.example/authorize", RedirectURI: "https://app.example/v1/oauth/callback", Scopes: []string{"openid"}, ResponseMode: "query", NonceRequired: nonce}
}

func w3dStartResult(t *testing.T, fields url.Values) oauth.SigninStartResult {
	t.Helper()
	u, err := url.Parse("https://issuer.example/authorize?" + fields.Encode())
	if err != nil {
		t.Fatal(err)
	}
	return oauth.SigninStartResult{RedirectURI: *u, TransactionID: "AQEBAQEBAQEBAQEBAQEBAQ", ExpiresAt: time.Unix(2000, 0)}
}

func w3dStartQuery() url.Values {
	return url.Values{"response_type": {"code"}, "response_mode": {"query"}, "client_id": {"client"}, "redirect_uri": {"https://app.example/v1/oauth/callback"}, "scope": {"openid"}, "state": {"s"}, "code_challenge": {"c"}, "code_challenge_method": {"S256"}}
}

// The redirect projection admits nonce only for a nonce profile and no
// unknown parameter, each at the exact expected field count.
func TestW3DSigninStartProjectionIsolatesNonceAndUnknownFields(t *testing.T) {
	now := time.Unix(1000, 0)
	withNonce := w3dStartQuery()
	withNonce.Set("nonce", "n")
	nonceForPlain := w3dStartQuery()
	nonceForPlain.Del("state")
	nonceForPlain.Set("nonce", "n")
	unknown := w3dStartQuery()
	unknown.Set("prompt", "login")
	for _, tc := range []struct {
		name   string
		nonce  bool
		fields url.Values
		want   bool
	}{
		{"plain", false, w3dStartQuery(), true},
		{"nonce profile", true, withNonce, true},
		{"nonce without nonce profile", false, nonceForPlain, false},
		{"unknown parameter", true, unknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validSigninStartProjection(w3dStartResult(t, tc.fields), w3dStartProfile(tc.nonce), now); got != tc.want {
				t.Fatalf("projection admitted=%v, want %v", got, tc.want)
			}
		})
	}
}
