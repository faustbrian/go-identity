package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const (
	impersonationTestParentCSRF = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	impersonationTestChildCSRF  = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	impersonationTestGrant      = "AAAAAAAAAAAAAAAAAAAAAQ"
)

func TestIdentitytestImpersonationStartSendsApprovedGrantAndSameCallerKey(t *testing.T) {
	var calls int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != `{"grantID":"`+impersonationTestGrant+`","expectedVersion":2}` || r.Method != http.MethodPost || r.URL.RequestURI() != "/v1/impersonation/start" || r.ContentLength != int64(len(body)) || len(r.Trailer) != 0 {
			t.Error("Start changed the exact approved-grant native POST")
		}
		if r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("X-CSRF-Token") != impersonationTestParentCSRF || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != "caller-existing-start-key" {
			t.Error("Start changed original Origin, parent synchronizer or caller key")
		}
		assertImpersonationNoAlternateAuthority(t, r)
		parent, cookieErr := r.Cookie("__Host-identity")
		if cookieErr != nil || parent.Value != "synthetic-parent-cookie" {
			t.Error("Start did not borrow the original parent browser jar")
		}
		if calls == 1 {
			if len(r.Cookies()) != 1 {
				t.Error("Start introduced a credential before native first delivery")
			}
			setImpersonationTestChildren(w)
		} else {
			child, childErr := r.Cookie("__Host-identity_impersonation")
			if childErr != nil || child.Value != "synthetic-child-cookie" || len(r.Cookies()) != 3 {
				t.Error("intentional same-key Start lost the caller's current browser jar")
			}
		}
		_, _ = fmt.Fprintf(w, `{"started":true,"credentialIssued":%t,"commitOutcome":"committed"}`, calls == 1)
	}))
	t.Cleanup(server.Close)
	client := impersonationTestClient(t, server, false)
	originalTransport, originalJar := client.Transport, client.Jar
	input := ImpersonationStartRequest{Client: client, Origin: server.URL, CSRF: impersonationTestParentCSRF, GrantID: impersonationTestGrant, RequestKey: "caller-existing-start-key"}
	for i := range 2 {
		response, err := IdentitytestImpersonationStart(t, t.Context(), input)
		if err != nil || response == nil || response.Request.GetBody != nil || response.Request.Context().Err() != nil {
			t.Fatal("Start failed or enabled sent-body replay")
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		want := fmt.Sprintf(`{"started":true,"credentialIssued":%t,"commitOutcome":"committed"}`, i == 0)
		if readErr != nil || string(body) != want || calls != i+1 {
			t.Fatal("Start consumed or reinterpreted the response, or repeated without caller intent")
		}
	}
	if client.Transport != originalTransport || client.Jar != originalJar {
		t.Fatal("Start replaced caller transport or browser jar")
	}
}

func TestIdentitytestImpersonationStartPreservesNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 403, 409, 421, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://"+r.Host+"/not-selected")
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"commitOutcome":"unknown","error":"synthetic-native"}`)
			}))
			t.Cleanup(server.Close)
			client := impersonationTestClient(t, server, false)
			var redirects int
			client.CheckRedirect = func(*http.Request, []*http.Request) error { redirects++; return nil }
			input := ImpersonationStartRequest{Client: client, Origin: server.URL, CSRF: impersonationTestParentCSRF, GrantID: impersonationTestGrant, RequestKey: "original-key"}
			response, err := IdentitytestImpersonationStart(t, t.Context(), input)
			if err != nil || response == nil || response.StatusCode != status || response.Header.Get("Retry-After") != "7" {
				t.Fatal("Start interpreted a completed native HTTP result")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != `{"commitOutcome":"unknown","error":"synthetic-native"}` || calls.Load() != 1 || redirects != 0 {
				t.Fatal("Start consumed the native response, automatically retried or followed a redirect")
			}
		})
	}
}

func TestIdentitytestImpersonationStartRejectsInvalidInputBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*ImpersonationStartRequest)
	}{
		{"missing client", func(r *ImpersonationStartRequest) { r.Client = nil }},
		{"missing jar", func(r *ImpersonationStartRequest) { r.Client.Jar = nil }},
		{"typed nil jar", func(r *ImpersonationStartRequest) { r.Client.Jar = (*cookiejar.Jar)(nil) }},
		{"unverified TLS", func(r *ImpersonationStartRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"noncanonical origin", func(r *ImpersonationStartRequest) { r.Origin += "/" }},
		{"nonlocal origin", func(r *ImpersonationStartRequest) { r.Origin = "https://example.invalid:443" }},
		{"missing CSRF", func(r *ImpersonationStartRequest) { r.CSRF = "" }},
		{"noncanonical CSRF", func(r *ImpersonationStartRequest) { r.CSRF += "=" }},
		{"missing grant", func(r *ImpersonationStartRequest) { r.GrantID = "" }},
		{"noncanonical grant", func(r *ImpersonationStartRequest) { r.GrantID += "=" }},
		{"missing key", func(r *ImpersonationStartRequest) { r.RequestKey = "" }},
		{"invalid key", func(r *ImpersonationStartRequest) { r.RequestKey = "original key" }},
		{"oversized key", func(r *ImpersonationStartRequest) { r.RequestKey = strings.Repeat("a", 257) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := ImpersonationStartRequest{Client: impersonationTestClient(t, server, false), Origin: server.URL, CSRF: impersonationTestParentCSRF, GrantID: impersonationTestGrant, RequestKey: "existing-key"}
			test.change(&input)
			response, err := IdentitytestImpersonationStart(t, t.Context(), input)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || calls.Load() != 0 {
				t.Fatal("Start accepted malformed custody or intent, or performed IO before validation")
			}
		})
	}
}

func TestIdentitytestImpersonationStartCancellationAndRedaction(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("canceled Start performed IO") }))
	t.Cleanup(server.Close)
	input := ImpersonationStartRequest{Client: impersonationTestClient(t, server, false), Origin: server.URL, CSRF: impersonationTestParentCSRF, GrantID: impersonationTestGrant, RequestKey: "private-start-key"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response, err := IdentitytestImpersonationStart(t, ctx, input)
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("Start lost caller cancellation")
	}
	if response, err := IdentitytestImpersonationStart(nil, t.Context(), input); response != nil || err == nil {
		t.Fatal("Start accepted a missing test lifecycle owner")
	}
	if response, err := IdentitytestImpersonationStart(t, nil, input); response != nil || err == nil {
		t.Fatal("Start accepted a missing context")
	}
	assertImpersonationRequestRedacted(t, input)
}

func TestIdentitytestImpersonationRejectsSingleOrdinaryCookieJarBeforeRequest(t *testing.T) {
	for _, operation := range []string{"start", "stop"} {
		for _, pointer := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/pointer=%t", operation, pointer), func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					_, _ = io.Copy(io.Discard, r.Body)
					setImpersonationTestChildren(w)
					_, _ = io.WriteString(w, `{"synthetic":"native-cookie-pair"}`)
				}))
				t.Cleanup(server.Close)
				fixture := adminInventoryTestFixture(t, server.URL, "__Host-identity")
				cookies, err := IdentitytestCookies(t.Context(), IdentitytestCookiesRequest{Session: fixture})
				if err != nil {
					t.Fatal("cannot create the existing single-ordinary-cookie fixture")
				}
				client := impersonationTestClient(t, server, false)
				client.Jar = cookies.Jar
				if pointer {
					client.Jar = &cookies.Jar
				}
				var response *http.Response
				if operation == "start" {
					response, err = IdentitytestImpersonationStart(t, t.Context(), ImpersonationStartRequest{Client: client, Origin: server.URL, CSRF: impersonationTestParentCSRF, GrantID: impersonationTestGrant, RequestKey: "original-key"})
				} else {
					response, err = IdentitytestImpersonationStop(t, t.Context(), ImpersonationStopRequest{Client: client, Origin: server.URL, CSRF: impersonationTestChildCSRF})
				}
				if response != nil {
					_ = response.Body.Close()
				}
				if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
					t.Fatal("impersonation helper accepted the known incompatible jar or invoked the native callback")
				}
				origin, _ := url.Parse(server.URL)
				original := cookies.Jar.Cookies(origin)
				if len(original) != 1 || original[0].Name != "__Host-identity" || len(cookies.Jar.OriginalCookies()) != 1 {
					t.Fatal("input rejection changed the existing ordinary-cookie helper or jar")
				}
			})
		}
	}
}

func TestIdentitytestImpersonationStartKeepsCallerDeadlineThroughBodyRead(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	wantDeadline, _ := ctx.Deadline()
	input := ImpersonationStartRequest{Client: impersonationTestClient(t, server, false), Origin: server.URL, CSRF: impersonationTestParentCSRF, GrantID: impersonationTestGrant, RequestKey: "original-key"}
	response, err := IdentitytestImpersonationStart(t, ctx, input)
	if err != nil || response == nil {
		t.Fatal("Start failed before returning the caller-owned unread body")
	}
	defer response.Body.Close()
	deadline, ok := response.Request.Context().Deadline()
	if !ok || !deadline.Equal(wantDeadline) {
		t.Fatal("Start extended the earlier caller deadline")
	}
	cancel()
	if _, err := io.ReadAll(response.Body); err == nil {
		t.Fatal("Start response reads ignored caller cancellation")
	}
}

func impersonationTestClient(t *testing.T, server *httptest.Server, child bool) *http.Client {
	t.Helper()
	client := *server.Client()
	transport := &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	t.Cleanup(transport.CloseIdleConnections)
	client.Transport = transport
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("cannot create isolated synthetic browser jar")
	}
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal("cannot parse local synthetic origin")
	}
	cookies := []*http.Cookie{{Name: "__Host-identity", Value: "synthetic-parent-cookie", Path: "/", Secure: true, HttpOnly: true}}
	if child {
		cookies = append(cookies, &http.Cookie{Name: "__Host-identity_impersonation", Value: "synthetic-child-cookie", Path: "/", Secure: true, HttpOnly: true}, &http.Cookie{Name: "__Host-identity_impersonation_csrf", Value: impersonationTestChildCSRF, Path: "/", Secure: true})
	}
	jar.SetCookies(origin, cookies)
	client.Jar = jar
	client.Timeout = time.Second
	return &client
}

func setImpersonationTestChildren(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "__Host-identity_impersonation", Value: "synthetic-child-cookie", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.SetCookie(w, &http.Cookie{Name: "__Host-identity_impersonation_csrf", Value: impersonationTestChildCSRF, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode})
}

func assertImpersonationNoAlternateAuthority(t *testing.T, r *http.Request) {
	t.Helper()
	for _, header := range []string{"Authorization", "X-API-Key", "X-Tenant-ID", "X-Actor-ID"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("impersonation helper introduced alternate authority")
		}
	}
}

func assertImpersonationRequestRedacted(t *testing.T, input any) {
	t.Helper()
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, input); !strings.Contains(got, "[REDACTED]") || strings.Contains(got, impersonationTestParentCSRF) || strings.Contains(got, impersonationTestChildCSRF) || strings.Contains(got, "private-start-key") {
			t.Fatal("impersonation request diagnostics exposed borrowed custody")
		}
	}
	if _, err := json.Marshal(input); err == nil {
		t.Fatal("impersonation request permitted implicit JSON export")
	}
	text, ok := input.(interface{ MarshalText() ([]byte, error) })
	if !ok {
		t.Fatal("impersonation request lacks textual export protection")
	}
	if _, err := text.MarshalText(); err == nil {
		t.Fatal("impersonation request permitted implicit text export")
	}
}
