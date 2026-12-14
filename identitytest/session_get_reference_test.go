package identitytest_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestSessionGetReferenceOriginRetainsPhysicalTLSAndOriginalCookie(t *testing.T) {
	for _, logical := range []string{"https://identity.example", "https://identity.example:9443"} {
		t.Run(logical, func(t *testing.T) {
			var calls atomic.Int32
			request := sessionGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				cookie, err := r.Cookie("__Host-identity")
				if r.Method != http.MethodGet || r.URL.Path != "/v1/session/get" || r.URL.RawQuery != "" || r.Body != nil && r.Body != http.NoBody || r.ContentLength != 0 || r.Host != strings.TrimPrefix(logical, "https://") || r.Header.Get("Origin") != logical || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != "" || r.Header.Get("Idempotency-Key") != "" || len(r.Cookies()) != 1 || err != nil || cookie.Value != "synthetic-inventory-original" || r.TLS == nil {
					t.Error("logical session read changed its bodyless envelope, trusted authority or original cookie")
				}
				for _, header := range []string{"Forwarded", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-For"} {
					if len(r.Header.Values(header)) != 0 {
						t.Error("logical session read invented forwarding authority")
					}
				}
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-unselected-replacement", Secure: true, HttpOnly: true, Path: "/"})
				w.Header().Set("X-Native-Outcome", "retained")
				io.WriteString(w, "unaltered native session result")
			}))
			request.ReferenceOrigin = logical
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			response, err := identitytest.IdentitytestSessionGet(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("explicit trusted logical session read did not return its native response")
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != "unaltered native session result" || response.StatusCode != http.StatusOK || response.Header.Get("X-Native-Outcome") != "retained" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.String() != request.Origin+"/v1/session/get" || response.Request.Host != strings.TrimPrefix(logical, "https://") || response.Request.GetBody != nil || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != originalJar || request.Client.Transport != originalTransport {
				t.Fatal("logical session read moved physical TLS/cookie custody, adopted replacement or reconstructed response")
			}
			copied, err := identitytest.IdentitytestCookies(t.Context(), identitytest.IdentitytestCookiesRequest{Session: *request.Session})
			physical, _ := url.Parse(request.Origin)
			virtual, _ := url.Parse(logical)
			if err != nil || len(copied.Jar.Cookies(virtual)) != 0 || len(copied.Jar.Cookies(physical)) != 1 || copied.Jar.Cookies(physical)[0].Value != "synthetic-inventory-original" {
				t.Fatal("logical authority rebound or replaced the original adopted session cookie")
			}
		})
	}
}

func TestIdentitytestSessionGetReferenceOriginStopsForeignRedirectBeforeDisclosure(t *testing.T) {
	var foreignCalls atomic.Int32
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		foreignCalls.Add(1)
	}))
	t.Cleanup(foreign.Close)
	var calls atomic.Int32
	request := sessionGetRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Host != "identity.example" || r.Header.Get("Origin") != "https://identity.example" {
			t.Error("redirect response did not originate at the selected logical authority")
		}
		w.Header().Set("Location", foreign.URL+"/must-not-receive-cookie")
		w.WriteHeader(http.StatusTemporaryRedirect)
		io.WriteString(w, "native redirect remains unread")
	}))
	request.ReferenceOrigin = "https://identity.example"
	request.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(foreign.Certificate())
	request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
	response, err := identitytest.IdentitytestSessionGet(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("logical session read lost original redirect response")
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusTemporaryRedirect || string(body) != "native redirect remains unread" || response.Header.Get("Location") != foreign.URL+"/must-not-receive-cookie" || calls.Load() != 1 || foreignCalls.Load() != 0 {
		t.Fatal("logical session read followed a foreign redirect or translated native refusal")
	}
}

func TestIdentitytestSessionGetReferenceOriginRejectsInvalidLogicalEndpointsBeforeNetwork(t *testing.T) {
	for _, logical := range []string{
		"http://private.invalid", "https://127.0.0.1:8443", "https://[::1]:8443", "https://Private.invalid", "https://private.invalid.",
		"https://private@identity.example", "https://private.invalid/", "https://private.invalid/path", "https://private.invalid?key=value", "https://private.invalid#fragment",
		"https://private.invalid:443", "https://private.invalid:09443", "https://private.invalid:65536", "https://private.invalid\n", "https://" + strings.Repeat("x", 257),
	} {
		t.Run(fmt.Sprint(len(logical))+logical[:min(len(logical), 30)], func(t *testing.T) {
			var calls atomic.Int32
			request := sessionGetRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			request.ReferenceOrigin = logical
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			response, err := identitytest.IdentitytestSessionGet(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid logical authority disclosed cookie custody or reached network")
			}
		})
	}
}

func TestIdentitytestSessionGetReferenceOriginCannotRetargetCookieOrTLS(t *testing.T) {
	for _, change := range []func(*identitytest.SessionGetRequest){
		func(r *identitytest.SessionGetRequest) { r.Origin = "https://127.0.0.1:1" },
		func(r *identitytest.SessionGetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "identity.example"
		},
		func(r *identitytest.SessionGetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		},
		func(r *identitytest.SessionGetRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		},
	} {
		var calls atomic.Int32
		request := sessionGetRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
		request.ReferenceOrigin = "https://identity.example"
		change(&request)
		response, err := identitytest.IdentitytestSessionGet(t, t.Context(), request)
		if response != nil || err == nil || calls.Load() != 0 {
			t.Fatal("logical authority retargeted original cookie or weakened physical TLS verification")
		}
	}
}
