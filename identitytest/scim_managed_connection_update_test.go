package identitytest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestIdentitytestSCIMManagedConnectionUpdateSendsOriginalIntent(t *testing.T) {
	request := scimUpdateTestRequest()
	request.ExpectedVersion = ^uint64(0) - 1
	request.RequestKey = "a!#$%&'*+-.^_`|~Z9"
	request.ProviderID = strings.Repeat("P", 128)
	request.Mappings = []SCIMManagedConnectionUpdateMapping{{Source: "displayName", Target: "exact.display", Writable: true}, {Source: "userName", Target: strings.Repeat("x", 128), Writable: true}}
	origin, _ := url.Parse(request.Origin)
	request.Client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-session", Value: "synthetic-original", Path: "/", Secure: true, HttpOnly: true}})
	body := &scimUpdateTestBody{Reader: strings.NewReader(`{"result":"synthetic-only"}`)}
	var calls int
	client := &http.Client{Jar: request.Client.Jar, Transport: scimUpdateTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		wire, err := io.ReadAll(r.Body)
		if err != nil || r.Method != http.MethodPost || r.URL.String() != request.Origin+"/v1/scim/connection-update" || r.GetBody != nil || r.ContentLength != int64(len(wire)) {
			t.Error("mapping update changed native route or made original intent replayable")
		}
		var got map[string]json.RawMessage
		var mappings []struct {
			Source   string `json:"source"`
			Target   string `json:"target"`
			Writable bool   `json:"writable"`
		}
		if json.Unmarshal(wire, &got) != nil || len(got) != 6 || string(got["organizationID"]) != `"`+request.OrganizationID+`"` || string(got["providerID"]) != `"`+request.ProviderID+`"` || string(got["connectionID"]) != `"`+request.ConnectionID+`"` || string(got["expectedVersion"]) != "18446744073709551614" || string(got["deprovisionPolicy"]) != `"remove-membership"` || json.Unmarshal(got["mappings"], &mappings) != nil || len(mappings) != 2 {
			t.Error("mapping update changed selected scope, version or closed mapping intent")
		} else {
			for i, mapping := range mappings {
				if mapping.Source != request.Mappings[i].Source || mapping.Target != request.Mappings[i].Target || mapping.Writable != request.Mappings[i].Writable {
					t.Error("mapping update reordered or substituted original mappings")
				}
			}
		}
		cookie, err := r.Cookie("__Host-session")
		if err != nil || cookie.Value != "synthetic-original" || len(r.Cookies()) != 1 || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" || r.Header.Get("Origin") != request.Origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != request.CSRF || r.Header.Get("Idempotency-Key") != request.RequestKey || len(r.Header.Values("X-CSRF-Token")) != 1 || len(r.Header.Values("Idempotency-Key")) != 1 {
			t.Error("mapping update replaced original browser custody or added alternate authority")
		}
		return &http.Response{StatusCode: 503, Header: http.Header{"X-Csrf-Token": {"synthetic-native-proof"}}, Body: body, Request: r}, nil
	})}
	wire, err := scimManagedConnectionUpdateBody(request)
	if err != nil {
		t.Fatal("valid native mapping update rejected", err)
	}
	response, err := sendSCIMManagedConnectionUpdate(t, t.Context(), client, origin, request, wire)
	if err != nil || response == nil || response.StatusCode != 503 || response.Header.Get("X-CSRF-Token") != "synthetic-native-proof" || body.reads != 0 || body.closes != 0 || calls != 1 {
		t.Fatal("mapping update consumed or interpreted the native response or retried")
	}
	_ = response.Body.Close()
}

func TestIdentitytestSCIMManagedConnectionUpdatePreservesBrowserAndNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 409, 429, 503, 302, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			var first []byte
			var mu sync.Mutex
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wire, _ := io.ReadAll(r.Body)
				mu.Lock()
				if calls.Add(1) == 1 {
					first = wire
				} else if string(first) != string(wire) {
					t.Error("explicit repeat changed original intent")
				}
				mu.Unlock()
				cookie, err := r.Cookie("__Host-session")
				if err != nil || cookie.Value != "synthetic-original" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || r.ProtoMajor != 1 || r.Header.Get("Authorization") != "" {
					t.Error("mapping update did not retain original verified browser request")
				}
				w.Header().Set("Location", "https://"+r.Host+"/never")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-CSRF-Token", "synthetic-not-adopted-proof")
				http.SetCookie(w, &http.Cookie{Name: "native-result", Value: "synthetic-only", Path: "/", Secure: true})
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"native":"synthetic mapping result"}`)
			}))
			t.Cleanup(server.Close)
			request := scimUpdateServerRequest(t, server)
			request.RequestKey = strings.Repeat("x", 256)
			var redirects int
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			originalMappings := append([]SCIMManagedConnectionUpdateMapping(nil), request.Mappings...)
			for range 2 {
				response, err := IdentitytestSCIMManagedConnectionUpdate(t, t.Context(), request)
				if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-not-adopted-proof" || response.Request.GetBody != nil || response.Request.Header.Get("Idempotency-Key") != request.RequestKey || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("mapping update changed native response or TLS custody", err)
				}
				wire, readErr := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if readErr != nil || string(wire) != `{"native":"synthetic mapping result"}` {
					t.Fatal("mapping update translated native result")
				}
			}
			origin, _ := url.Parse(request.Origin)
			var resultCookie bool
			for _, cookie := range originalJar.Cookies(origin) {
				resultCookie = resultCookie || cookie.Name == "native-result"
			}
			if calls.Load() != 2 || redirects != 0 || request.Client.Transport != originalTransport || request.Client.Jar != originalJar || request.Client.Timeout != 0 || !resultCookie || !reflect.DeepEqual(request.Mappings, originalMappings) || request.CSRF != "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
				t.Fatal("mapping update retried, followed redirect, mutated intent or replaced borrowed browser ownership")
			}
		})
	}
}

func TestIdentitytestSCIMManagedConnectionUpdateRejectsInvalidInputsBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*SCIMManagedConnectionUpdateRequest)
	}{
		{"missing client", func(r *SCIMManagedConnectionUpdateRequest) { r.Client = nil }},
		{"missing jar", func(r *SCIMManagedConnectionUpdateRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *SCIMManagedConnectionUpdateRequest) { var jar *cookiejar.Jar; r.Client.Jar = jar }},
		{"missing transport", func(r *SCIMManagedConnectionUpdateRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *SCIMManagedConnectionUpdateRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *SCIMManagedConnectionUpdateRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"foreign origin", func(r *SCIMManagedConnectionUpdateRequest) { r.Origin = "https://foreign.invalid:8443" }},
		{"origin path", func(r *SCIMManagedConnectionUpdateRequest) { r.Origin += "/" }},
		{"missing CSRF", func(r *SCIMManagedConnectionUpdateRequest) { r.CSRF = "" }},
		{"invalid CSRF", func(r *SCIMManagedConnectionUpdateRequest) { r.CSRF = "synthetic-invalid" }},
		{"missing key", func(r *SCIMManagedConnectionUpdateRequest) { r.RequestKey = "" }},
		{"long key", func(r *SCIMManagedConnectionUpdateRequest) { r.RequestKey = strings.Repeat("x", 257) }},
		{"key separator", func(r *SCIMManagedConnectionUpdateRequest) { r.RequestKey = "original/key" }},
		{"missing organization", func(r *SCIMManagedConnectionUpdateRequest) { r.OrganizationID = "" }},
		{"zero organization", func(r *SCIMManagedConnectionUpdateRequest) { r.OrganizationID = "AAAAAAAAAAAAAAAAAAAAAA" }},
		{"missing connection", func(r *SCIMManagedConnectionUpdateRequest) { r.ConnectionID = "" }},
		{"noncanonical connection", func(r *SCIMManagedConnectionUpdateRequest) { r.ConnectionID = "AAAAAAAAAAAAAAAAAAAAAR" }},
		{"missing provider", func(r *SCIMManagedConnectionUpdateRequest) { r.ProviderID = "" }},
		{"long provider", func(r *SCIMManagedConnectionUpdateRequest) { r.ProviderID = strings.Repeat("x", 129) }},
		{"provider separator", func(r *SCIMManagedConnectionUpdateRequest) { r.ProviderID = "provider/selection" }},
		{"provider whitespace", func(r *SCIMManagedConnectionUpdateRequest) { r.ProviderID = "provider selection" }},
		{"zero version", func(r *SCIMManagedConnectionUpdateRequest) { r.ExpectedVersion = 0 }},
		{"overflow successor", func(r *SCIMManagedConnectionUpdateRequest) { r.ExpectedVersion = ^uint64(0) }},
		{"unselected policy", func(r *SCIMManagedConnectionUpdateRequest) { r.DeprovisionPolicy = "suspend" }},
		{"missing mappings", func(r *SCIMManagedConnectionUpdateRequest) { r.Mappings = nil }},
		{"excess mappings", func(r *SCIMManagedConnectionUpdateRequest) {
			r.Mappings = append(r.Mappings, r.Mappings[0], r.Mappings[0])
		}},
		{"missing userName", func(r *SCIMManagedConnectionUpdateRequest) { r.Mappings[0].Source = "displayName" }},
		{"unselected source", func(r *SCIMManagedConnectionUpdateRequest) { r.Mappings[0].Source = "emails" }},
		{"readonly mapping", func(r *SCIMManagedConnectionUpdateRequest) { r.Mappings[0].Writable = false }},
		{"empty target", func(r *SCIMManagedConnectionUpdateRequest) { r.Mappings[0].Target = "" }},
		{"long target", func(r *SCIMManagedConnectionUpdateRequest) { r.Mappings[0].Target = strings.Repeat("x", 129) }},
		{"non-ASCII target", func(r *SCIMManagedConnectionUpdateRequest) { r.Mappings[0].Target = "display☃" }},
		{"duplicate source", func(r *SCIMManagedConnectionUpdateRequest) {
			r.Mappings = append(r.Mappings, SCIMManagedConnectionUpdateMapping{Source: "userName", Target: "other", Writable: true})
		}},
		{"duplicate target", func(r *SCIMManagedConnectionUpdateRequest) {
			r.Mappings = append(r.Mappings, SCIMManagedConnectionUpdateMapping{Source: "displayName", Target: r.Mappings[0].Target, Writable: true})
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := scimUpdateServerRequest(t, server)
			test.change(&request)
			response, err := IdentitytestSCIMManagedConnectionUpdate(t, t.Context(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || calls.Load() != 0 {
				t.Fatal("invalid mapping update was not rejected before HTTP")
			}
		})
	}
}

func TestIdentitytestSCIMManagedConnectionUpdateLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := IdentitytestSCIMManagedConnectionUpdate(owner, context.Background(), SCIMManagedConnectionUpdateRequest{}); response != nil || err == nil {
			t.Fatal("mapping update accepted absent owner")
		}
	}
	if response, err := IdentitytestSCIMManagedConnectionUpdate(t, nil, SCIMManagedConnectionUpdateRequest{}); response != nil || err == nil {
		t.Fatal("mapping update accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestSCIMManagedConnectionUpdate(t, ctx, SCIMManagedConnectionUpdateRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("mapping update lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	request := scimUpdateServerRequest(t, server)
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = IdentitytestSCIMManagedConnectionUpdate(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("mapping update ended response lifetime before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("mapping update did not bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("mapping update cleanup failed to cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("mapping update cleanup failed to close response body")
	}
	ctx, cancel = context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	response, err := IdentitytestSCIMManagedConnectionUpdate(t, ctx, request)
	if err != nil || response == nil {
		t.Fatal("mapping update did not return native headers", err)
	}
	_ = response.Body.Close()
	want, _ := ctx.Deadline()
	got, bounded := response.Request.Context().Deadline()
	if !bounded || !got.Equal(want) {
		t.Fatal("mapping update extended earlier context deadline")
	}
	request.Client.Timeout = 30 * time.Millisecond
	response, err = IdentitytestSCIMManagedConnectionUpdate(t, t.Context(), request)
	if err != nil || response == nil {
		t.Fatal("mapping update did not return native headers", err)
	}
	defer response.Body.Close()
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("mapping update exceeded earlier client timeout")
	}
}

func TestIdentitytestSCIMManagedConnectionUpdateSanitizesUncertainIOWithoutRetry(t *testing.T) {
	request := scimUpdateTestRequest()
	origin, _ := url.Parse(request.Origin)
	wire, err := scimManagedConnectionUpdateBody(request)
	if err != nil {
		t.Fatal("valid mapping update rejected", err)
	}
	var calls int
	client := &http.Client{Transport: scimUpdateTestTransport(func(*http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("synthetic-private-transport")
	})}
	response, err := sendSCIMManagedConnectionUpdate(t, t.Context(), client, origin, request, wire)
	var unavailable identity.UnavailableError
	if response != nil || !errors.As(err, &unavailable) || strings.Contains(err.Error(), "synthetic-private") || calls != 1 {
		t.Fatal("mapping update accepted, replayed or disclosed uncertain IO")
	}
}

func TestSCIMManagedConnectionUpdateRequestRedactsCustody(t *testing.T) {
	request := SCIMManagedConnectionUpdateRequest{Origin: "synthetic-private-origin", CSRF: "synthetic-private-proof", RequestKey: "synthetic-private-key", OrganizationID: "synthetic-private-org", ConnectionID: "synthetic-private-connection", ProviderID: "synthetic-private-provider", Mappings: []SCIMManagedConnectionUpdateMapping{{Source: "userName", Target: "synthetic-private-target", Writable: true}}}
	for _, value := range []any{request, &request, request.Mappings[0], &request.Mappings[0]} {
		for _, wire := range []string{fmt.Sprint(value), fmt.Sprintf("%#v", value), fmt.Sprintf("%+v", value)} {
			if strings.Contains(wire, "synthetic-private") {
				t.Fatal("mapping update formatting disclosed borrowed custody or intent")
			}
		}
		if wire, err := json.Marshal(value); err == nil || len(wire) != 0 {
			t.Fatal("mapping update implicitly serialized JSON custody or intent")
		}
	}
	if wire, err := request.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("mapping update implicitly serialized text custody")
	}
	if wire, err := request.Mappings[0].MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("mapping update implicitly serialized text intent")
	}
}

func scimUpdateTestRequest() SCIMManagedConnectionUpdateRequest {
	jar, _ := cookiejar.New(nil)
	return SCIMManagedConnectionUpdateRequest{Client: &http.Client{Jar: jar, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()}}}, Origin: "https://127.0.0.1:8443", CSRF: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", RequestKey: "original-scim-mapping-update", OrganizationID: "AAAAAAAAAAAAAAAAAAAAAg", ProviderID: "selected-provider", ConnectionID: "AAAAAAAAAAAAAAAAAAAAAQ", ExpectedVersion: 7, DeprovisionPolicy: "remove-membership", Mappings: []SCIMManagedConnectionUpdateMapping{{Source: "userName", Target: "selectedUserName", Writable: true}}}
}

func scimUpdateServerRequest(t testing.TB, server *httptest.Server) SCIMManagedConnectionUpdateRequest {
	t.Helper()
	request := scimUpdateTestRequest()
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	client.Jar = request.Client.Jar
	request.Client, request.Origin = &client, server.URL
	origin, _ := url.Parse(request.Origin)
	client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-session", Value: "synthetic-original", Path: "/", Secure: true, HttpOnly: true}})
	return request
}

type scimUpdateTestTransport func(*http.Request) (*http.Response, error)

func (f scimUpdateTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type scimUpdateTestBody struct {
	io.Reader
	reads, closes int
}

func (b *scimUpdateTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *scimUpdateTestBody) Close() error               { b.closes++; return nil }
