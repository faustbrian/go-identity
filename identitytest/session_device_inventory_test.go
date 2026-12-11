package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
	"github.com/faustbrian/go-identity/session"
)

func TestIdentitytestSessionDeviceInventoryPreservesPageAndOptionalFilter(t *testing.T) {
	const cursor = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	lastSeen := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	want := identitytest.SessionDeviceInventoryPage{
		Sessions:   []identitytest.SessionDevice{{SessionID: "device-a", Label: "Laptop <untrusted>", LastSeenAt: lastSeen, ExpiresAt: lastSeen.Add(time.Hour), Current: true}},
		NextCursor: cursor,
	}
	for _, filter := range []struct {
		name  string
		value *bool
		wire  string
	}{
		{name: "omitted"},
		{name: "explicit false", value: new(bool), wire: "false"},
		{name: "explicit true", value: inventoryBool(true), wire: "true"},
	} {
		t.Run(filter.name, func(t *testing.T) {
			want := want
			want.Sessions = append([]identitytest.SessionDevice(nil), want.Sessions...)
			if filter.value != nil && *filter.value {
				want.Sessions[0].Current = false
				want.Sessions[0].Inactive = true
			}
			var calls atomic.Int32
			request := inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				cookie, err := r.Cookie("__Host-identity")
				if err != nil || cookie.Value != "synthetic-inventory-original" || len(r.Cookies()) != 1 {
					t.Error("inventory lost the adopted cookie or borrowed ambient browser custody")
				}
				if r.Method != http.MethodGet || r.URL.Path != "/v1/session/list" || r.Header.Get("Origin") != "https://"+r.Host || r.ContentLength != 0 {
					t.Error("inventory changed the native exact-origin empty GET")
				}
				for _, header := range []string{"Authorization", "X-API-Key", "X-CSRF-Token", "Idempotency-Key"} {
					if r.Header.Get(header) != "" {
						t.Error("inventory added alternate authority or a mutation header")
					}
				}
				query := r.URL.Query()
				_, present := query["includeInactive"]
				if query.Get("limit") != "1" || query.Get("includeInactive") != filter.wire || present != (filter.value != nil) {
					t.Error("inventory normalized the explicit optional filter or page limit")
				}
				w.Header().Set("Content-Type", "application/json")
				if call == 1 {
					if _, present := query["cursor"]; present {
						t.Error("first page sent a fabricated empty cursor")
					}
					_ = json.NewEncoder(w).Encode(want)
					return
				}
				if query.Get("cursor") != cursor {
					t.Error("continuation cursor was changed")
				}
				// Filtering can legitimately yield no display rows and still
				// advance the native raw-record scan.
				io.WriteString(w, `{"sessions":[],"nextCursor":"`+cursor+`"}`)
			}))
			request.IncludeInactive = filter.value
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			page, err := identitytest.IdentitytestSessionDeviceInventory(t, context.Background(), request)
			if err != nil || !reflect.DeepEqual(page, want) {
				t.Fatal("inventory changed the complete native display page", err)
			}
			request.Cursor = page.NextCursor
			page, err = identitytest.IdentitytestSessionDeviceInventory(t, context.Background(), request)
			if err != nil || page.Sessions == nil || len(page.Sessions) != 0 || page.NextCursor != cursor || calls.Load() != 2 {
				t.Fatal("inventory lost an empty filtered continuation page", err)
			}
			if request.Client.Transport != originalTransport || request.Client.Jar != originalJar || request.Client.Timeout != 0 {
				t.Fatal("inventory changed the caller-owned client")
			}
		})
	}
}

func TestIdentitytestSessionDeviceInventoryAnonymousAndNativeDenial(t *testing.T) {
	for _, status := range []int{401, 403, 429, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			anonymous := status == http.StatusUnauthorized
			request := inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if anonymous && r.Header.Get("Cookie") != "" {
					t.Error("anonymous probe borrowed ambient credentials")
				}
				if !anonymous {
					cookie, err := r.Cookie("__Host-identity")
					if err != nil || cookie.Value != "synthetic-inventory-original" {
						t.Error("denied authenticated probe lost original custody")
					}
				}
				w.WriteHeader(status)
				io.WriteString(w, `{"error":"synthetic-private-response"}`)
			}))
			if anonymous {
				request.Session = nil
			}
			page, err := identitytest.IdentitytestSessionDeviceInventory(t, context.Background(), request)
			var denied identitytest.SessionDeviceInventoryHTTPError
			if !errors.As(err, &denied) || denied.StatusCode != status || page.Sessions != nil || page.NextCursor != "" || strings.Contains(err.Error(), "synthetic-private-response") {
				t.Fatal("denial lost its native status, returned metadata or disclosed its body")
			}
		})
	}
}

func TestIdentitytestSessionDeviceInventoryRejectsUnsafeInputBeforeRead(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(*identitytest.SessionDeviceInventoryRequest)
	}{
		{"zero limit", func(r *identitytest.SessionDeviceInventoryRequest) { r.Limit = 0 }},
		{"oversized limit", func(r *identitytest.SessionDeviceInventoryRequest) { r.Limit = 101 }},
		{"oversized cursor", func(r *identitytest.SessionDeviceInventoryRequest) { r.Cursor = strings.Repeat("A", 216) }},
		{"cursor injection", func(r *identitytest.SessionDeviceInventoryRequest) { r.Cursor = "private&userID=other" }},
		{"unadopted session", func(r *identitytest.SessionDeviceInventoryRequest) { r.Session = new(identitytest.SessionFixture) }},
		{"foreign port", func(r *identitytest.SessionDeviceInventoryRequest) { r.Origin = "https://127.0.0.1:1" }},
		{"foreign host", func(r *identitytest.SessionDeviceInventoryRequest) { r.Origin = "https://example.invalid:443" }},
		{"wrong scheme", func(r *identitytest.SessionDeviceInventoryRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"origin path", func(r *identitytest.SessionDeviceInventoryRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.SessionDeviceInventoryRequest) { r.Origin += "?userID=other" }},
		{"no client", func(r *identitytest.SessionDeviceInventoryRequest) { r.Client = nil }},
		{"unverified TLS", func(r *identitytest.SessionDeviceInventoryRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"ambient proxy", func(r *identitytest.SessionDeviceInventoryRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			var reads atomic.Int32
			request := inventoryRequest(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reads.Add(1) }))
			test.change(&request)
			page, err := identitytest.IdentitytestSessionDeviceInventory(t, context.Background(), request)
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || page.Sessions != nil || reads.Load() != 0 {
				t.Fatal("unsafe inventory request reached the network or returned metadata")
			}
		})
	}
}

func TestIdentitytestSessionDeviceInventoryRejectsMalformedOrMutatingResponse(t *testing.T) {
	const device = `{"sessionID":"device-a","label":"display","lastSeenAt":"2026-12-01T10:00:00Z","expiresAt":"2026-12-01T11:00:00Z","current":true,"inactive":false}`
	for _, test := range []struct {
		name   string
		body   string
		header string
	}{
		{name: "missing page", body: `{}`},
		{name: "null page", body: `{"sessions":null}`},
		{name: "too many rows", body: `{"sessions":[` + device + `,` + device + `]}`},
		{name: "missing fields", body: `{"sessions":[{"sessionID":"device-a"}]}`},
		{name: "missing explicit false", body: `{"sessions":[` + strings.Replace(device, `,"inactive":false`, "", 1) + `]}`},
		{name: "unbounded label", body: `{"sessions":[` + strings.Replace(device, `"display"`, `"`+strings.Repeat("a", 129)+`"`, 1) + `]}`},
		{name: "control label", body: `{"sessions":[` + strings.Replace(device, `"display"`, `"display\n"`, 1) + `]}`},
		{name: "noncanonical device ID", body: `{"sessions":[` + strings.Replace(device, `"device-a"`, `"device a"`, 1) + `]}`},
		{name: "invalid timestamp", body: `{"sessions":[` + strings.Replace(device, `"2026-12-01T10:00:00Z"`, `"not-a-time"`, 1) + `]}`},
		{name: "invalid lifetime", body: `{"sessions":[` + strings.Replace(device, `"2026-12-01T11:00:00Z"`, `"2026-12-01T09:00:00Z"`, 1) + `]}`},
		{name: "inactive current device", body: `{"sessions":[` + strings.Replace(device, `"inactive":false`, `"inactive":true`, 1) + `]}`},
		{name: "unexpected authority", body: `{"sessions":[],"bearer":"synthetic-private-response"}`},
		{name: "invalid continuation", body: `{"sessions":[],"nextCursor":"private&other=1"}`},
		{name: "trailing data", body: `{"sessions":[]} {"private":true}`},
		{name: "oversized response", body: strings.Repeat(" ", 256<<10) + `{"sessions":[]}`},
		{name: "cookie mutation", body: `{"sessions":[]}`, header: "Set-Cookie"},
		{name: "proof mutation", body: `{"sessions":[]}`, header: "X-CSRF-Token"},
		{name: "authority response", body: `{"sessions":[]}`, header: "Authorization"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.header == "Set-Cookie" {
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-mutated", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
				} else if test.header != "" {
					w.Header().Set(test.header, "synthetic-private-response")
				}
				io.WriteString(w, test.body)
			}))
			page, err := identitytest.IdentitytestSessionDeviceInventory(t, context.Background(), request)
			if err == nil || page.Sessions != nil || strings.Contains(err.Error(), "synthetic-private-response") {
				t.Fatal("malformed or mutating response escaped as a display page")
			}
			jar, err := identitytest.IdentitytestCookies(context.Background(), identitytest.IdentitytestCookiesRequest{Session: *request.Session})
			origin, _ := url.Parse(request.Origin)
			cookies := jar.Jar.Cookies(origin)
			if err != nil || len(cookies) != 1 || cookies[0].Value != "synthetic-inventory-original" {
				t.Fatal("read response changed adopted original custody")
			}
		})
	}
}

func TestIdentitytestSessionDeviceInventoryNeverFollowsRedirects(t *testing.T) {
	var foreignCalls atomic.Int32
	foreign := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { foreignCalls.Add(1) }))
	t.Cleanup(foreign.Close)
	request := inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, foreign.URL+"/private", http.StatusTemporaryRedirect)
	}))
	request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("borrowed caller redirect policy"); return nil }
	_, err := identitytest.IdentitytestSessionDeviceInventory(t, context.Background(), request)
	var denied identitytest.SessionDeviceInventoryHTTPError
	if !errors.As(err, &denied) || denied.StatusCode != http.StatusTemporaryRedirect || foreignCalls.Load() != 0 {
		t.Fatal("inventory followed a redirect or lost the HTTP failure")
	}
}

func TestIdentitytestSessionDeviceInventoryAcceptsPublishedUpperBounds(t *testing.T) {
	const cursor = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAYQ"
	request := inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("limit") != "100" || r.URL.Query().Get("cursor") != cursor {
			t.Error("inventory changed the upper-bound page limit or opaque cursor")
		}
		page := identitytest.SessionDeviceInventoryPage{Sessions: make([]identitytest.SessionDevice, 100)}
		for i := range page.Sessions {
			page.Sessions[i] = identitytest.SessionDevice{
				SessionID: fmt.Sprintf("device-%03d", i), Label: strings.Repeat("a", 128),
				LastSeenAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
				ExpiresAt:  time.Date(2026, 12, 1, 11, 0, 0, 0, time.UTC),
			}
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	request.Limit, request.Cursor = 100, cursor
	page, err := identitytest.IdentitytestSessionDeviceInventory(t, context.Background(), request)
	if err != nil || len(page.Sessions) != 100 || len(page.Sessions[99].Label) != 128 {
		t.Fatal("inventory rejected a bounded native 100-device page", err)
	}
}

func TestIdentitytestSessionDeviceInventoryHonorsInFlightCancellation(t *testing.T) {
	request := inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	page, err := identitytest.IdentitytestSessionDeviceInventory(t, ctx, request)
	if !errors.Is(err, context.DeadlineExceeded) || page.Sessions != nil {
		t.Fatal("inventory lost the response-read deadline or returned a partial page")
	}
}

func TestIdentitytestSessionDeviceInventoryCancellationCleanupAndRedaction(t *testing.T) {
	request := inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"sessions":[]}`) }))
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if _, err := identitytest.IdentitytestSessionDeviceInventory(owner, context.Background(), request); err == nil {
			t.Fatal("inventory accepted no test lifecycle owner")
		}
	}
	if _, err := identitytest.IdentitytestSessionDeviceInventory(t, nil, request); err == nil {
		t.Fatal("inventory accepted no context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := identitytest.IdentitytestSessionDeviceInventory(t, ctx, request); !errors.Is(err, context.Canceled) {
		t.Fatal("inventory lost caller cancellation")
	}
	var expired identitytest.SessionDeviceInventoryRequest
	t.Run("fixture lifetime", func(t *testing.T) {
		expired = inventoryRequest(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"sessions":[]}`) }))
	})
	if _, err := identitytest.IdentitytestSessionDeviceInventory(t, context.Background(), expired); err == nil {
		t.Fatal("inventory used a cleaned-up fixture")
	}
	for _, text := range []string{fmt.Sprint(request), fmt.Sprintf("%#v", request)} {
		if strings.Contains(text, "synthetic-inventory-original") || strings.Contains(text, request.Origin) {
			t.Fatal("request diagnostics disclosed fixture custody")
		}
	}
	if _, err := json.Marshal(request); err == nil {
		t.Fatal("inventory request allowed implicit credential serialization")
	}
}

func inventoryBool(value bool) *bool { return &value }

// This protocol fixture proves transport behavior, not Reference authentication.
// The parent-owned Reference proof must supply its real committed signin.
func inventoryRequest(t *testing.T, handler http.Handler) identitytest.SessionDeviceInventoryRequest {
	t.Helper()
	policy := ordinaryPolicy(t)
	cookie := ordinaryCookie(t, policy, "synthetic-inventory-original", session.BrowserSession, time.Now())
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fixture-signin" {
			http.SetCookie(w, &cookie)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	client := passwordLoginRequest(t, server).Client
	t.Cleanup(client.Transport.(*http.Transport).CloseIdleConnections)
	response, err := client.Get(server.URL + "/fixture-signin")
	if err != nil {
		t.Fatal("could not get fixture's original HTTPS cookie response")
	}
	defer response.Body.Close()
	fixture, err := identitytest.NewSessionFixture(t, response, policy)
	if err != nil {
		t.Fatal("could not adopt fixture's original response", err)
	}
	origin, _ := url.Parse(server.URL)
	client.Jar.SetCookies(origin, []*http.Cookie{{Name: "ambient", Value: "synthetic-must-not-send"}})
	return identitytest.SessionDeviceInventoryRequest{Client: client, Origin: server.URL, Session: &fixture, Limit: 1}
}
