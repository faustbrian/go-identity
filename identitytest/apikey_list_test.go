package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestAPIKeyListPreservesPersonalNativePageIntent(t *testing.T) {
	for _, test := range []struct {
		name   string
		limit  uint16
		cursor string
		query  string
	}{
		{"first page", 1, "", "limit=1"},
		{"continuation", 2, "Original_Server-Cursor_09", "cursor=Original_Server-Cursor_09&limit=2"},
		{"maximum native shape", 200, strings.Repeat("aZ09_-", 85) + "_-", "cursor=" + strings.Repeat("aZ09_-", 85) + "_-&limit=200"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			const nativeBody = `{"keys":[],"nextCursor":"Server_Next-Cursor"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				query := r.URL.Query()
				queryCount := 1
				if test.cursor != "" {
					queryCount++
				}
				if r.Method != http.MethodGet || r.URL.Path != "/v1/apikey/list" || r.URL.RawQuery != test.query || r.URL.ForceQuery || len(query) != queryCount || query.Get("cursor") != test.cursor || len(query["limit"]) != 1 || len(query["cursor"]) > 1 {
					t.Error("API-key list changed the original bounded personal page selection")
				}
				if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Type")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 {
					t.Error("API-key list introduced a body or mutation request metadata")
				}
				if r.Header.Get("Authorization") != "Bearer "+apiKeyCreateBearer || len(r.Header.Values("Authorization")) != 1 || len(r.Cookies()) != 0 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 {
					t.Error("API-key list changed the original bearer or introduced alternate authority")
				}
				_, _ = io.WriteString(w, nativeBody)
			}))
			t.Cleanup(server.Close)
			request := apiKeyListRequest(t, server)
			request.Limit, request.Cursor = test.limit, test.cursor
			response, err := identitytest.IdentitytestAPIKeyList(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("finite personal API-key page failed")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != nativeBody || calls.Load() != 1 || request.Limit != test.limit || request.Cursor != test.cursor {
				t.Fatal("API-key list consumed a continuation, followed pagination or changed original inputs")
			}
		})
	}
}

func TestIdentitytestAPIKeyListPreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 405, 421, 429, 503, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			t.Parallel()
			release := make(chan struct{})
			var calls atomic.Int32
			body := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-private-cookie", Secure: true})
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, body)
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			request := apiKeyListRequest(t, server)
			jar := &organizationCreateObservedJar{}
			request.Client.Jar = jar
			transport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestAPIKeyList(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("helper read the unavailable response body before returning")
			}
			deadline, bounded := response.Request.Context().Deadline()
			originalDeadline, _ := ctx.Deadline()
			got, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(got) != body || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.String() != server.URL+"/v1/apikey/list?limit=2" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("helper consumed, reconstructed or reclassified native response custody")
			}
			if !bounded || !deadline.Equal(originalDeadline) || response.Request.GetBody != nil || calls.Load() != 1 || jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.Client.Jar != jar || request.Client.Transport != transport || request.Client.Timeout != 0 {
				t.Fatal("helper lost bounded independent IO or accessed caller cookie/client custody")
			}
		})
	}
}

func TestIdentitytestAPIKeyListRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.APIKeyListRequest)
	}{
		{"no limit", func(r *identitytest.APIKeyListRequest) { r.Limit = 0 }},
		{"limit beyond native maximum", func(r *identitytest.APIKeyListRequest) { r.Limit = 201 }},
		{"maximum uint16 limit", func(r *identitytest.APIKeyListRequest) { r.Limit = ^uint16(0) }},
		{"oversized cursor", func(r *identitytest.APIKeyListRequest) { r.Cursor = strings.Repeat("a", 513) }},
		{"padded cursor", func(r *identitytest.APIKeyListRequest) { r.Cursor = "private=" }},
		{"cursor with slash", func(r *identitytest.APIKeyListRequest) { r.Cursor = "private/cursor" }},
		{"cursor with plus", func(r *identitytest.APIKeyListRequest) { r.Cursor = "private+cursor" }},
		{"cursor with query syntax", func(r *identitytest.APIKeyListRequest) { r.Cursor = "private&organizationID=other" }},
		{"cursor with whitespace", func(r *identitytest.APIKeyListRequest) { r.Cursor = "private cursor" }},
		{"cursor with control", func(r *identitytest.APIKeyListRequest) { r.Cursor = "private\x7f" }},
		{"cursor with UTF-8", func(r *identitytest.APIKeyListRequest) { r.Cursor = "privateÜ" }},
		{"cursor with invalid UTF-8", func(r *identitytest.APIKeyListRequest) { r.Cursor = "private\xff" }},
		{"no bearer", func(r *identitytest.APIKeyListRequest) { r.Bearer = "" }},
		{"prefixed bearer", func(r *identitytest.APIKeyListRequest) { r.Bearer = "Bearer " + r.Bearer }},
		{"no client", func(r *identitytest.APIKeyListRequest) { r.Client = nil }},
		{"default transport", func(r *identitytest.APIKeyListRequest) { r.Client.Transport = nil }},
		{"custom transport", func(r *identitytest.APIKeyListRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.APIKeyListRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.APIKeyListRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.APIKeyListRequest) { r.Origin = "https://private.invalid:8443" }},
		{"HTTP origin", func(r *identitytest.APIKeyListRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *identitytest.APIKeyListRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.APIKeyListRequest) { r.Origin += "?private=1" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := apiKeyListRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestAPIKeyList(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid || strings.Contains(err.Error(), "private") {
				t.Fatal("invalid API-key page was not safely rejected")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid API-key page reached the network")
	}
}

func TestIdentitytestAPIKeyListRequiresLifecycleAndPreservesCancellation(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestAPIKeyList(owner, context.Background(), identitytest.APIKeyListRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
			t.Fatal("helper accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestAPIKeyList(t, nil, identitytest.APIKeyListRequest{})
	if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
		t.Fatal("helper accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response, err = identitytest.IdentitytestAPIKeyList(t, ctx, identitytest.APIKeyListRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("helper lost original cancellation")
	}
	ctx, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	response, err = identitytest.IdentitytestAPIKeyList(t, ctx, identitytest.APIKeyListRequest{})
	if response != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("helper lost original expired deadline")
	}
}

func TestIdentitytestAPIKeyListResponseCleanup(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	var response *http.Response
	t.Run("caller owns body until cleanup", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestAPIKeyList(t, context.Background(), apiKeyListRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("helper canceled caller-owned body early")
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("helper failed to bound caller-owned response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the response body")
	}
}

func TestIdentitytestAPIKeyListDoesNotReplayUncertainRequest(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not exercise uncertain API-key page request")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestAPIKeyList(t, t.Context(), apiKeyListRequest(t, server))
	if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 || strings.Contains(err.Error(), apiKeyCreateBearer) || strings.Contains(err.Error(), server.URL) {
		t.Fatal("uncertain API-key page request was repeated or disclosed custody")
	}
}

func TestAPIKeyListRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.APIKeyListRequest{Origin: "https://private.invalid:8443", Bearer: "private-bearer", Limit: 2, Cursor: "private-cursor"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("API-key page request formatting disclosed private inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key page request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("API-key page request allowed implicit text export")
	}
}

func apiKeyListRequest(t testing.TB, server *httptest.Server) identitytest.APIKeyListRequest {
	t.Helper()
	base := apiKeyCreateRequest(t, server)
	return identitytest.APIKeyListRequest{Client: base.Client, Origin: base.Origin, Bearer: base.Bearer, Limit: 2}
}
