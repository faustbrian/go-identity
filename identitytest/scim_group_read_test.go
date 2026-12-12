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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestSCIMGroupReadPreservesUnreadNativeResponse(t *testing.T) {
	for _, operation := range []string{"get", "list"} {
		for _, status := range []int{200, 400, 401, 403, 404, 429, 503, 307} {
			t.Run(fmt.Sprintf("%s/%d", operation, status), func(t *testing.T) {
				release := make(chan struct{})
				var calls atomic.Int32
				bearer := "scim1.Original.Connection.Secret"
				query := url.Values{"attributes": {"displayName"}}
				path := "/scim/v2/Groups"
				if operation == "get" {
					path += "/Group-Original._~"
				}
				server, client := scimGroupReadServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					assertSCIMGroupReadRequest(t, r, path, bearer, query)
					w.Header().Set("Content-Type", "application/scim+json")
					w.Header().Set("Cache-Control", "no-store")
					w.Header().Set("Retry-After", "7")
					w.Header().Set("ETag", `"native-version:7"`)
					w.Header().Set("Location", "https://foreign.invalid/private")
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-not-adopted", Path: "/", Secure: true, HttpOnly: true})
					w.WriteHeader(status)
					w.(http.Flusher).Flush()
					select {
					case <-release:
						_, _ = io.WriteString(w, `{"native":"unchanged"}`)
					case <-r.Context().Done():
					}
				}))
				ambient := &scimGroupObservedJar{}
				client.Jar = ambient
				originalTransport := client.Transport
				client.CheckRedirect = func(*http.Request, []*http.Request) error {
					t.Error("Group read invoked caller redirect policy")
					return nil
				}
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				var response *http.Response
				var err error
				if operation == "get" {
					response, err = identitytest.IdentitytestSCIMGroupGet(t, ctx, identitytest.SCIMGroupGetRequest{
						Client: client, Origin: server.URL, Bearer: bearer, ResourceID: "Group-Original._~", Attributes: "displayName",
					})
				} else {
					response, err = identitytest.IdentitytestSCIMGroupList(t, ctx, identitytest.SCIMGroupListRequest{
						Client: client, Origin: server.URL, Bearer: bearer, Attributes: "displayName",
					})
				}
				close(release)
				if err != nil || response == nil {
					t.Fatal("Group read consumed an unavailable body before handoff", err)
				}
				defer response.Body.Close()
				body, err := io.ReadAll(response.Body)
				if err != nil || string(body) != `{"native":"unchanged"}` || response.StatusCode != status ||
					response.Header.Get("ETag") != `"native-version:7"` || response.Header.Get("Content-Type") != "application/scim+json" ||
					response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Retry-After") != "7" ||
					response.Header.Get("Location") != "https://foreign.invalid/private" || len(response.Cookies()) != 1 ||
					response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("Group read changed native response or verified TLS custody")
				}
				deadline, bounded := response.Request.Context().Deadline()
				wantDeadline, _ := ctx.Deadline()
				if !bounded || !deadline.Equal(wantDeadline) || calls.Load() != 1 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 ||
					client.Transport != originalTransport || client.Jar != ambient || client.Timeout != 0 {
					t.Fatal("Group read retried, followed redirect, changed custody or lost earlier deadline")
				}
			})
		}
	}
}

func TestIdentitytestSCIMGroupListPreservesOriginalScalars(t *testing.T) {
	for _, scenario := range []struct {
		name, bearer, filter, sortOrder string
		start, count                    *int
	}{
		{name: "omitted native defaults", bearer: "x"},
		{name: "anonymous"},
		{name: "zero retained", bearer: "opaque+/_~==", start: new(int), count: new(int)},
		{name: "negative native normalization", bearer: "x", start: scimGroupInt(-3), count: scimGroupInt(-1)},
		{name: "machine integer extremes", bearer: "x", start: scimGroupInt(-int(^uint(0)>>1) - 1), count: scimGroupInt(int(^uint(0) >> 1))},
		{name: "encoded once", bearer: "scim1.Original.Connection.Secret", filter: `displayName eq "a+b%2F&count=7"`, sortOrder: "descending"},
		{name: "malformed native expression forwarded", bearer: "x", filter: "displayName[", sortOrder: "ascending"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			query := url.Values{}
			if scenario.filter != "" {
				query.Set("filter", scenario.filter)
			}
			if scenario.sortOrder != "" {
				query.Set("sortOrder", scenario.sortOrder)
			}
			if scenario.start != nil {
				query.Set("startIndex", fmt.Sprint(*scenario.start))
			}
			if scenario.count != nil {
				query.Set("count", fmt.Sprint(*scenario.count))
			}
			var calls atomic.Int32
			server, client := scimGroupReadServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				assertSCIMGroupReadRequest(t, r, "/scim/v2/Groups", scenario.bearer, query)
				w.WriteHeader(http.StatusBadRequest)
			}))
			response, err := identitytest.IdentitytestSCIMGroupList(t, t.Context(), identitytest.SCIMGroupListRequest{
				Client: client, Origin: server.URL, Bearer: scenario.bearer, Filter: scenario.filter,
				SortOrder: scenario.sortOrder, StartIndex: scenario.start, Count: scenario.count,
			})
			if err != nil || response == nil || response.StatusCode != http.StatusBadRequest || calls.Load() != 1 {
				t.Fatal("Group List changed native scalar or denial semantics", err)
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestSCIMGroupReadRejectsMalformedInputsBeforeNetwork(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*identitytest.SCIMGroupGetRequest)
	}{
		{"missing resource", func(r *identitytest.SCIMGroupGetRequest) { r.ResourceID = "" }},
		{"dot resource", func(r *identitytest.SCIMGroupGetRequest) { r.ResourceID = "." }},
		{"dot-dot resource", func(r *identitytest.SCIMGroupGetRequest) { r.ResourceID = ".." }},
		{"search resource", func(r *identitytest.SCIMGroupGetRequest) { r.ResourceID = ".search" }},
		{"escaped resource", func(r *identitytest.SCIMGroupGetRequest) { r.ResourceID = "private%2Fgroup" }},
		{"nested resource", func(r *identitytest.SCIMGroupGetRequest) { r.ResourceID = "private/group" }},
		{"non-ASCII resource", func(r *identitytest.SCIMGroupGetRequest) { r.ResourceID = "privateÜ" }},
		{"oversized resource", func(r *identitytest.SCIMGroupGetRequest) { r.ResourceID = strings.Repeat("g", 129) }},
		{"bearer scheme", func(r *identitytest.SCIMGroupGetRequest) { r.Bearer = "Bearer private" }},
		{"bearer interior padding", func(r *identitytest.SCIMGroupGetRequest) { r.Bearer = "private=token" }},
		{"bearer only padding", func(r *identitytest.SCIMGroupGetRequest) { r.Bearer = "=" }},
		{"bearer newline", func(r *identitytest.SCIMGroupGetRequest) { r.Bearer = "private\r\nAuthorization: other" }},
		{"bearer oversized", func(r *identitytest.SCIMGroupGetRequest) { r.Bearer = strings.Repeat("b", 8193) }},
		{"invalid projection UTF-8", func(r *identitytest.SCIMGroupGetRequest) { r.Attributes = "private\xff" }},
		{"oversized projection", func(r *identitytest.SCIMGroupGetRequest) { r.Attributes = strings.Repeat("a", 8193) }},
		{"expanded URI overflow", func(r *identitytest.SCIMGroupGetRequest) { r.ExcludedAttributes = strings.Repeat("%", 3000) }},
		{"missing client", func(r *identitytest.SCIMGroupGetRequest) { r.Client = nil }},
		{"custom dialer", func(r *identitytest.SCIMGroupGetRequest) {
			r.Client.Transport.(*http.Transport).DialContext = (&net.Dialer{}).DialContext
		}},
		{"unverified TLS", func(r *identitytest.SCIMGroupGetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.SCIMGroupGetRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"HTTP2 opt-in", func(r *identitytest.SCIMGroupGetRequest) {
			r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true
		}},
		{"foreign origin", func(r *identitytest.SCIMGroupGetRequest) { r.Origin = "https://private.invalid:443" }},
		{"origin path", func(r *identitytest.SCIMGroupGetRequest) { r.Origin += "/" }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			server, client := scimGroupReadServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			req := identitytest.SCIMGroupGetRequest{Client: client, Origin: server.URL, Bearer: "original", ResourceID: "original"}
			scenario.change(&req)
			response, err := identitytest.IdentitytestSCIMGroupGet(t, t.Context(), req)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("malformed Group Get input reached network or escaped redaction")
			}
		})
	}
	for _, change := range []func(*identitytest.SCIMGroupListRequest){
		func(r *identitytest.SCIMGroupListRequest) { r.SortOrder = "Descending" },
		func(r *identitytest.SCIMGroupListRequest) { r.Filter = "private\xff" },
		func(r *identitytest.SCIMGroupListRequest) { r.SortBy = strings.Repeat("p", 8193) },
		func(r *identitytest.SCIMGroupListRequest) { r.Attributes = strings.Repeat("%", 3000) },
	} {
		var calls atomic.Int32
		server, client := scimGroupReadServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
		req := identitytest.SCIMGroupListRequest{Client: client, Origin: server.URL, Bearer: "original"}
		change(&req)
		response, err := identitytest.IdentitytestSCIMGroupList(t, t.Context(), req)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
			t.Fatal("malformed Group List input reached network")
		}
	}
}

func TestIdentitytestSCIMGroupReadCancellationAndCleanup(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		response, err := identitytest.IdentitytestSCIMGroupList(owner, context.Background(), identitytest.SCIMGroupListRequest{})
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("Group read accepted a missing test owner")
		}
	}
	if response, err := identitytest.IdentitytestSCIMGroupList(t, nil, identitytest.SCIMGroupListRequest{}); response != nil || err == nil {
		t.Fatal("Group read accepted a nil context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestSCIMGroupList(t, ctx, identitytest.SCIMGroupListRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("Group read lost original context cancellation")
	}
	stopped := make(chan struct{})
	server, client := scimGroupReadServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(stopped)
	}))
	var response *http.Response
	t.Run("owner", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestSCIMGroupList(t, t.Context(), identitytest.SCIMGroupListRequest{Client: client, Origin: server.URL, Bearer: "original"})
		if err != nil || response == nil {
			t.Fatal("Group read did not return before body completion", err)
		}
	})
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("test-owner cleanup did not cancel native body IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test-owner cleanup left the response readable")
	}
}

func TestSCIMGroupReadRequestsRedactCustody(t *testing.T) {
	for _, request := range []any{
		identitytest.SCIMGroupGetRequest{Origin: "private", Bearer: "private", ResourceID: "private", Attributes: "private"},
		identitytest.SCIMGroupListRequest{Origin: "private", Bearer: "private", Filter: "private", SortBy: "private"},
	} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
			if output := fmt.Sprintf(format, request); strings.Contains(output, "private") || !strings.Contains(output, "[REDACTED]") {
				t.Fatal("Group read request disclosed borrowed custody")
			}
		}
		if _, err := json.Marshal(request); err == nil {
			t.Fatal("Group read request allowed implicit JSON export")
		}
		if _, err := request.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil {
			t.Fatal("Group read request allowed implicit text export")
		}
	}
}

func scimGroupReadServer(t *testing.T, handler http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	// Go 1.27 httptest.Server.Client installs a custom DialContext, which the
	// verified-loopback profile deliberately rejects. Match passwordLoginRequest
	// by borrowing only the fixture's TLS trust into an ordinary HTTP transport.
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	client.Timeout = 0
	return server, &client
}

func assertSCIMGroupReadRequest(t *testing.T, r *http.Request, path, bearer string, query url.Values) {
	t.Helper()
	if r.Method != http.MethodGet || r.URL.Path != path || r.URL.RawPath != "" || r.URL.EscapedPath() != path || r.URL.RawQuery != query.Encode() ||
		r.ContentLength != 0 || r.Body != nil && r.Body != http.NoBody || len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 || r.ProtoMajor != 1 {
		t.Error("Group read changed exact bodyless path/query or HTTP/1 custody")
	}
	for _, header := range []string{"Cookie", "Origin", "X-API-Key", "X-CSRF-Token", "Proxy-Authorization", "Idempotency-Key", "Content-Type", "Content-Encoding", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Range", "Forwarded", "X-Forwarded-Host", "X-Forwarded-For"} {
		if len(r.Header.Values(header)) != 0 {
			t.Error("Group read introduced unselected authority or request metadata")
		}
	}
	if bearer == "" && len(r.Header.Values("Authorization")) != 0 || bearer != "" && (len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Authorization") != "Bearer "+bearer) {
		t.Error("Group read changed original opaque bearer custody")
	}
}

func scimGroupInt(value int) *int { return &value }

type scimGroupObservedJar struct{ reads, writes atomic.Int32 }

func (j *scimGroupObservedJar) Cookies(*url.URL) []*http.Cookie {
	j.reads.Add(1)
	return []*http.Cookie{{Name: "__Host-identity", Value: "ambient-not-selected"}}
}

func (j *scimGroupObservedJar) SetCookies(*url.URL, []*http.Cookie) { j.writes.Add(1) }
