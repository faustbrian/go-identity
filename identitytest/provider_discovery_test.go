package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestProviderDiscoveryPreservesOpaqueContinuation(t *testing.T) {
	for _, shape := range []struct {
		limit  uint16
		cursor string
	}{{1, ""}, {2, "Original_Opaque-Cursor09"}, {100, strings.Repeat("aZ09_-", 85) + "_-"}} {
		t.Run(strconv.Itoa(int(shape.limit)), func(t *testing.T) {
			const next = "Native_Original-Continuation"
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				cursor := shape.cursor
				if call == 2 {
					cursor = next
				}
				assertProviderDiscovery(t, r, shape.limit, cursor)
				if call == 1 {
					_, _ = io.WriteString(w, `{"page":[{"id":"native-provider","displayName":"Native provider","supportedModes":["authorization_code"]}],"nextCursor":"`+next+`"}`)
					return
				}
				_, _ = io.WriteString(w, `{"page":[]}`)
			}))
			t.Cleanup(server.Close)
			request := providerDiscoveryRequest(t, server)
			request.Limit, request.Cursor = shape.limit, shape.cursor
			response, err := identitytest.IdentitytestProviderDiscovery(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("original public-provider page failed", err)
			}
			var page struct {
				Page       []json.RawMessage `json:"page"`
				NextCursor string            `json:"nextCursor"`
			}
			err = json.NewDecoder(response.Body).Decode(&page)
			_ = response.Body.Close()
			if err != nil || len(page.Page) != 1 || page.NextCursor != next || calls.Load() != 1 || request.Cursor != shape.cursor || request.Limit != shape.limit {
				t.Fatal("helper changed native page or automatically traversed continuation")
			}
			request.Cursor = page.NextCursor
			response, err = identitytest.IdentitytestProviderDiscovery(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("explicit public-provider continuation failed", err)
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != `{"page":[]}` || calls.Load() != 2 || response.Request.GetBody != nil {
				t.Fatal("helper changed empty native page or performed extra IO")
			}
		})
	}
}

func TestIdentitytestProviderDiscoveryPreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 401, 403, 404, 405, 421, 429, 503, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			body := `{"native":"` + strings.Repeat("x", 20000) + `"}`
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertProviderDiscovery(t, r, 1, "")
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-Native-Outcome", "retained")
				http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic-not-adopted", Secure: true})
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, body)
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			request := providerDiscoveryRequest(t, server)
			ambient := &organizationCreateObservedJar{}
			request.Client.Jar = ambient
			originalTransport := request.Client.Transport
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("helper invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestProviderDiscovery(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("helper consumed withheld native body before handoff", err)
			}
			defer response.Body.Close()
			read, readErr := io.ReadAll(response.Body)
			if readErr != nil || string(read) != body || response.StatusCode != status || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("X-Native-Outcome") != "retained" || response.Header.Get("Retry-After") != "7" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Location") != "https://foreign.invalid/private" || len(response.Cookies()) != 1 {
				t.Fatal("helper consumed, translated or rebuilt native response")
			}
			deadline, bounded := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if !bounded || !deadline.Equal(wantDeadline) || calls.Load() != 1 || response.Request.GetBody != nil || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || request.Client.Jar != ambient || request.Client.Transport != originalTransport || request.Client.Timeout != 0 {
				t.Fatal("helper changed caller custody, acquired authority, redirected or retried")
			}
		})
	}
}

func TestIdentitytestProviderDiscoveryRejectsInvalidInputsBeforeConnect(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.ProviderDiscoveryRequest)
	}{
		{"missing required limit", func(r *identitytest.ProviderDiscoveryRequest) { r.Limit = 0 }},
		{"limit above native bound", func(r *identitytest.ProviderDiscoveryRequest) { r.Limit = 101 }},
		{"long cursor", func(r *identitytest.ProviderDiscoveryRequest) { r.Cursor = strings.Repeat("a", 513) }},
		{"cursor whitespace", func(r *identitytest.ProviderDiscoveryRequest) { r.Cursor = "Original cursor" }},
		{"cursor padded base64", func(r *identitytest.ProviderDiscoveryRequest) { r.Cursor = "Original=" }},
		{"cursor query injection", func(r *identitytest.ProviderDiscoveryRequest) { r.Cursor = "Original&provider=other" }},
		{"cursor NUL", func(r *identitytest.ProviderDiscoveryRequest) { r.Cursor = "Original\x00" }},
		{"cursor non-ASCII", func(r *identitytest.ProviderDiscoveryRequest) { r.Cursor = "Originalé" }},
		{"nil client", func(r *identitytest.ProviderDiscoveryRequest) { r.Client = nil }},
		{"HTTP origin", func(r *identitytest.ProviderDiscoveryRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"foreign host", func(r *identitytest.ProviderDiscoveryRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *identitytest.ProviderDiscoveryRequest) { r.Origin += "/" }},
		{"subject override", func(r *identitytest.ProviderDiscoveryRequest) { r.Origin += "?userID=other" }},
		{"unverified TLS", func(r *identitytest.ProviderDiscoveryRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *identitytest.ProviderDiscoveryRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var connections, calls atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			server.StartTLS()
			t.Cleanup(server.Close)
			request := providerDiscoveryRequest(t, server)
			scenario.change(&request)
			response, err := identitytest.IdentitytestProviderDiscovery(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || connections.Load() != 0 || calls.Load() != 0 {
				t.Fatal("invalid public-provider input reached authority or opened connection")
			}
		})
	}
}

func TestIdentitytestProviderDiscoveryLifetimeAndCancellation(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := identitytest.IdentitytestProviderDiscovery(owner, context.Background(), identitytest.ProviderDiscoveryRequest{}); response != nil || err == nil {
			t.Fatal("helper accepted absent lifecycle owner")
		}
	}
	if response, err := identitytest.IdentitytestProviderDiscovery(t, nil, identitytest.ProviderDiscoveryRequest{}); response != nil || err == nil {
		t.Fatal("helper accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestProviderDiscovery(t, ctx, identitytest.ProviderDiscoveryRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("helper lost original cancellation")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	request := providerDiscoveryRequest(t, server)
	var response *http.Response
	t.Run("response lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestProviderDiscovery(t, context.Background(), request)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("helper canceled caller-owned body before handoff", err)
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("helper failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("cleanup failed to cancel response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("cleanup failed to close response body")
	}
}

func TestIdentitytestProviderDiscoveryInFlightCancellationAndNoAutomaticRetry(t *testing.T) {
	for _, mode := range []string{"context", "client timeout", "transport failure"} {
		t.Run(mode, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if mode == "transport failure" {
					connection, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error("cannot exercise failed public read")
						return
					}
					_ = connection.Close()
					return
				}
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			request := providerDiscoveryRequest(t, server)
			request.Cursor = "Original-private-cursor"
			ctx := t.Context()
			if mode == "context" {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 200*time.Millisecond)
				defer cancel()
			} else if mode == "client timeout" {
				request.Client.Timeout = 200 * time.Millisecond
			}
			response, err := identitytest.IdentitytestProviderDiscovery(t, ctx, request)
			if response != nil || err == nil || calls.Load() != 1 {
				t.Fatal("helper lost cancellation, fabricated response or automatically retried")
			}
			if mode == "context" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("helper lost original context deadline")
			}
			if strings.Contains(err.Error(), request.Origin) || strings.Contains(err.Error(), request.Cursor) {
				t.Fatal("helper error exposed fixture, continuation or transport details")
			}
		})
	}
}

func TestIdentitytestProviderDiscoveryRequestRedactsCustody(t *testing.T) {
	request := identitytest.ProviderDiscoveryRequest{Origin: "private-origin", Cursor: "private-cursor", Limit: 7}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
		if printed != "identitytest.ProviderDiscoveryRequest([REDACTED])" {
			t.Fatal("request formatting traversed borrowed custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("request allowed implicit textual export")
	}
}

func providerDiscoveryRequest(t *testing.T, server *httptest.Server) identitytest.ProviderDiscoveryRequest {
	t.Helper()
	// This real TLS fixture proves transport behavior, not native discovery.
	// The separate Reference proof exercises the actual configured catalog.
	client := passwordLoginRequest(t, server).Client
	t.Cleanup(client.CloseIdleConnections)
	return identitytest.ProviderDiscoveryRequest{Client: client, Origin: server.URL, Limit: 1}
}

func assertProviderDiscovery(t *testing.T, r *http.Request, limit uint16, cursor string) {
	t.Helper()
	query := url.Values{"limit": {strconv.FormatUint(uint64(limit), 10)}}
	if cursor != "" {
		query.Set("cursor", cursor)
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1))
	if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Method != http.MethodGet || r.URL.Path != "/v1/oauth/provider-list" || r.URL.EscapedPath() != "/v1/oauth/provider-list" || r.URL.RawQuery != query.Encode() || r.URL.ForceQuery || len(r.Trailer) != 0 || r.ProtoMajor != 1 {
		t.Error("helper changed exact public query, route or bodyless HTTP/1 read")
	}
	if len(r.Cookies()) != 0 {
		t.Error("public helper acquired ambient cookie authority")
	}
	for _, header := range []string{"Authorization", "Cookie", "Origin", "Content-Type", "X-CSRF-Token", "Idempotency-Key", "X-API-Key"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("public helper introduced credentials or mutation metadata")
		}
	}
}
