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
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestIdentitytestOrganizationAPIKeyMetadataPreservesExactNativeScope(t *testing.T) {
	for _, operation := range organizationAPIKeyMetadataOperations() {
		t.Run(operation.name, func(t *testing.T) {
			for _, shape := range []struct {
				name, organizationID, keyID, cursor string
				limit                               uint16
			}{
				{"original IDs and first page", "Original/Org?Ü&=+%", "Original/Key?Ü&=+%", "", 1},
				{"native boundaries and continuation", strings.Repeat("&", 128), strings.Repeat("%", 128), strings.Repeat("aZ09_-", 85) + "_-", 200},
			} {
				t.Run(shape.name, func(t *testing.T) {
					var calls atomic.Int32
					const nativeBody = `{"keys":[],"nextCursor":"Original_Server-Next"}`
					server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						calls.Add(1)
						query := url.Values{"organizationID": {shape.organizationID}}
						if operation.name == "get" {
							query.Set("keyID", shape.keyID)
							if r.URL.Path != "/v1/apikey/get" {
								t.Error("organization metadata changed the native get route")
							}
						} else {
							query.Set("limit", fmt.Sprint(shape.limit))
							if shape.cursor != "" {
								query.Set("cursor", shape.cursor)
							}
							if r.URL.Path != "/v1/apikey/list" {
								t.Error("organization metadata changed the native list route")
							}
						}
						body, err := io.ReadAll(r.Body)
						if r.Method != http.MethodGet || r.URL.RawQuery != query.Encode() || r.URL.ForceQuery || r.URL.Query().Get("organizationID") != shape.organizationID || len(r.URL.Query()["organizationID"]) != 1 {
							t.Error("organization metadata changed the exact original native scope or selection")
						}
						if err != nil || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Type")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 {
							t.Error("organization metadata introduced a body or mutation metadata")
						}
						if r.Header.Get("Authorization") != "Bearer "+apiKeyCreateBearer || len(r.Header.Values("Authorization")) != 1 || len(r.Cookies()) != 0 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 {
							t.Error("organization metadata changed the original native bearer authority")
						}
						_, _ = io.WriteString(w, nativeBody)
					}))
					t.Cleanup(server.Close)
					request := organizationAPIKeyMetadataRequest(t, server)
					request.organizationID, request.keyID = shape.organizationID, shape.keyID
					request.limit, request.cursor = shape.limit, shape.cursor
					response, err := operation.send(t, t.Context(), request)
					if err != nil || response == nil {
						t.Fatal("finite organization metadata request failed")
					}
					body, readErr := io.ReadAll(response.Body)
					_ = response.Body.Close()
					if readErr != nil || string(body) != nativeBody || calls.Load() != 1 || request.organizationID != shape.organizationID || request.keyID != shape.keyID || request.cursor != shape.cursor {
						t.Fatal("organization metadata consumed a continuation, repeated IO or changed original input")
					}
				})
			}
		})
	}
}

func TestIdentitytestOrganizationAPIKeyMetadataPreservesUnreadNativeResponses(t *testing.T) {
	for _, operation := range organizationAPIKeyMetadataOperations() {
		t.Run(operation.name, func(t *testing.T) {
			for _, status := range []int{200, 400, 401, 403, 404, 405, 421, 429, 503, 307, 308} {
				t.Run(fmt.Sprint(status), func(t *testing.T) {
					t.Parallel()
					var calls atomic.Int32
					release := make(chan struct{})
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
					request := organizationAPIKeyMetadataRequest(t, server)
					jar := &organizationCreateObservedJar{}
					request.client.Jar = jar
					transport := request.client.Transport
					request.client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
					ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
					defer cancel()
					response, err := operation.send(t, ctx, request)
					close(release)
					if err != nil || response == nil {
						t.Fatal("organization metadata read an unavailable body or rejected a native outcome")
					}
					deadline, bounded := response.Request.Context().Deadline()
					originalDeadline, _ := ctx.Deadline()
					read, readErr := io.ReadAll(response.Body)
					_ = response.Body.Close()
					if readErr != nil || string(read) != body || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.Host != strings.TrimPrefix(server.URL, "https://") || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
						t.Fatal("organization metadata consumed or reconstructed native response custody")
					}
					if !bounded || !deadline.Equal(originalDeadline) || response.Request.GetBody != nil || calls.Load() != 1 || jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.client.Jar != jar || request.client.Transport != transport || request.client.Timeout != 0 {
						t.Fatal("organization metadata lost bounded independent IO or accessed caller cookie/client custody")
					}
				})
			}
		})
	}
}

func TestIdentitytestOrganizationAPIKeyMetadataRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, operation := range organizationAPIKeyMetadataOperations() {
		t.Run(operation.name, func(t *testing.T) {
			cases := []struct {
				name   string
				change func(*organizationAPIKeyMetadataInput)
			}{
				{"no organization ID", func(r *organizationAPIKeyMetadataInput) { r.organizationID = "" }},
				{"oversized organization ID", func(r *organizationAPIKeyMetadataInput) { r.organizationID = strings.Repeat("o", 129) }},
				{"invalid UTF-8 organization ID", func(r *organizationAPIKeyMetadataInput) { r.organizationID = "private\xff" }},
				{"whitespace organization ID", func(r *organizationAPIKeyMetadataInput) { r.organizationID = "private organization" }},
				{"control organization ID", func(r *organizationAPIKeyMetadataInput) { r.organizationID = "private\x7f" }},
				{"no bearer", func(r *organizationAPIKeyMetadataInput) { r.bearer = "" }},
				{"prefixed bearer", func(r *organizationAPIKeyMetadataInput) { r.bearer = "Bearer " + r.bearer }},
				{"no client", func(r *organizationAPIKeyMetadataInput) { r.client = nil }},
				{"default transport", func(r *organizationAPIKeyMetadataInput) { r.client.Transport = nil }},
				{"custom transport", func(r *organizationAPIKeyMetadataInput) { r.client.Transport = loginUnsafeTransport{} }},
				{"unverified TLS", func(r *organizationAPIKeyMetadataInput) {
					r.client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
				}},
				{"proxy", func(r *organizationAPIKeyMetadataInput) {
					r.client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
				}},
				{"foreign origin", func(r *organizationAPIKeyMetadataInput) { r.origin = "https://private.invalid:8443" }},
				{"HTTP origin", func(r *organizationAPIKeyMetadataInput) { r.origin = strings.Replace(r.origin, "https:", "http:", 1) }},
				{"origin path", func(r *organizationAPIKeyMetadataInput) { r.origin += "/" }},
				{"origin query", func(r *organizationAPIKeyMetadataInput) { r.origin += "?private=1" }},
			}
			if operation.name == "get" {
				cases = append(cases, []struct {
					name   string
					change func(*organizationAPIKeyMetadataInput)
				}{
					{"no key ID", func(r *organizationAPIKeyMetadataInput) { r.keyID = "" }},
					{"oversized key ID", func(r *organizationAPIKeyMetadataInput) { r.keyID = strings.Repeat("k", 129) }},
					{"invalid UTF-8 key ID", func(r *organizationAPIKeyMetadataInput) { r.keyID = "private\xff" }},
					{"whitespace key ID", func(r *organizationAPIKeyMetadataInput) { r.keyID = "private key" }},
					{"control key ID", func(r *organizationAPIKeyMetadataInput) { r.keyID = "private\x7f" }},
				}...)
			} else {
				cases = append(cases, []struct {
					name   string
					change func(*organizationAPIKeyMetadataInput)
				}{
					{"no limit", func(r *organizationAPIKeyMetadataInput) { r.limit = 0 }},
					{"excessive limit", func(r *organizationAPIKeyMetadataInput) { r.limit = 201 }},
					{"maximum uint16 limit", func(r *organizationAPIKeyMetadataInput) { r.limit = ^uint16(0) }},
					{"oversized cursor", func(r *organizationAPIKeyMetadataInput) { r.cursor = strings.Repeat("a", 513) }},
					{"padded cursor", func(r *organizationAPIKeyMetadataInput) { r.cursor = "private=" }},
					{"slash cursor", func(r *organizationAPIKeyMetadataInput) { r.cursor = "private/cursor" }},
					{"plus cursor", func(r *organizationAPIKeyMetadataInput) { r.cursor = "private+cursor" }},
					{"whitespace cursor", func(r *organizationAPIKeyMetadataInput) { r.cursor = "private cursor" }},
					{"control cursor", func(r *organizationAPIKeyMetadataInput) { r.cursor = "private\x7f" }},
					{"UTF-8 cursor", func(r *organizationAPIKeyMetadataInput) { r.cursor = "privateÜ" }},
					{"invalid UTF-8 cursor", func(r *organizationAPIKeyMetadataInput) { r.cursor = "private\xff" }},
				}...)
			}
			for _, test := range cases {
				t.Run(test.name, func(t *testing.T) {
					request := organizationAPIKeyMetadataRequest(t, server)
					test.change(&request)
					response, err := operation.send(t, t.Context(), request)
					if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid || strings.Contains(err.Error(), "private") {
						t.Fatal("invalid organization metadata input was not safely rejected")
					}
				})
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid organization metadata reached the network")
	}
}

func TestIdentitytestOrganizationAPIKeyMetadataRequiresLifecycleAndPreservesCancellation(t *testing.T) {
	for _, operation := range organizationAPIKeyMetadataOperations() {
		t.Run(operation.name, func(t *testing.T) {
			var absent *testing.T
			for _, owner := range []testing.TB{nil, absent} {
				response, err := operation.send(owner, context.Background(), organizationAPIKeyMetadataInput{})
				if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
					t.Fatal("organization metadata accepted absent test ownership")
				}
			}
			response, err := operation.send(t, nil, organizationAPIKeyMetadataInput{})
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("organization metadata accepted absent context ownership")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			response, err = operation.send(t, ctx, organizationAPIKeyMetadataInput{})
			if response != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("organization metadata lost original cancellation")
			}
			ctx, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer stop()
			response, err = operation.send(t, ctx, organizationAPIKeyMetadataInput{})
			if response != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("organization metadata lost original expired deadline")
			}
		})
	}
}

func TestIdentitytestOrganizationAPIKeyMetadataResponseCleanup(t *testing.T) {
	for _, operation := range organizationAPIKeyMetadataOperations() {
		t.Run(operation.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			var response *http.Response
			t.Run("caller owns body until cleanup", func(t *testing.T) {
				var err error
				response, err = operation.send(t, context.Background(), organizationAPIKeyMetadataRequest(t, server))
				if err != nil || response == nil || response.Request.Context().Err() != nil {
					t.Fatal("organization metadata canceled caller-owned body early")
				}
				deadline, bounded := response.Request.Context().Deadline()
				if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
					t.Fatal("organization metadata failed to bound response IO")
				}
			})
			if response == nil || response.Request.Context().Err() == nil {
				t.Fatal("test cleanup did not cancel organization metadata IO")
			}
			if _, err := response.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("test cleanup did not close the organization metadata body")
			}
		})
	}
}

func TestIdentitytestOrganizationAPIKeyMetadataPreservesInFlightCancellation(t *testing.T) {
	for _, operation := range organizationAPIKeyMetadataOperations() {
		t.Run(operation.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				cancel()
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			response, err := operation.send(t, ctx, organizationAPIKeyMetadataRequest(t, server))
			if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
				t.Fatal("organization metadata lost in-flight cancellation")
			}
		})
	}
}

func TestIdentitytestOrganizationAPIKeyMetadataDoesNotReplayUncertainRequest(t *testing.T) {
	for _, operation := range organizationAPIKeyMetadataOperations() {
		t.Run(operation.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("could not exercise uncertain organization metadata request")
					return
				}
				_ = connection.Close()
			}))
			t.Cleanup(server.Close)
			response, err := operation.send(t, t.Context(), organizationAPIKeyMetadataRequest(t, server))
			if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 || strings.Contains(err.Error(), apiKeyCreateBearer) || strings.Contains(err.Error(), server.URL) {
				t.Fatal("uncertain organization metadata was repeated or disclosed custody")
			}
		})
	}
}

func TestOrganizationAPIKeyMetadataRequestsRedactFormattingAndSerialization(t *testing.T) {
	get := identitytest.OrganizationAPIKeyGetRequest{Origin: "https://private.invalid:8443", Bearer: "private-bearer", OrganizationID: "private-organization", KeyID: "private-key"}
	list := identitytest.OrganizationAPIKeyListRequest{Origin: get.Origin, Bearer: get.Bearer, OrganizationID: get.OrganizationID, Limit: 2, Cursor: "private-cursor"}
	for _, request := range []interface{ MarshalText() ([]byte, error) }{get, list} {
		for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
			if strings.Contains(printed, "private") {
				t.Fatal("organization metadata formatting disclosed private inputs")
			}
		}
		if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("organization metadata allowed implicit JSON export")
		}
		if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("organization metadata allowed implicit text export")
		}
	}
}

type organizationAPIKeyMetadataInput struct {
	client                                        *http.Client
	origin, bearer, organizationID, keyID, cursor string
	limit                                         uint16
}

func organizationAPIKeyMetadataRequest(t testing.TB, server *httptest.Server) organizationAPIKeyMetadataInput {
	t.Helper()
	base := apiKeyCreateRequest(t, server)
	return organizationAPIKeyMetadataInput{client: base.Client, origin: base.Origin, bearer: base.Bearer, organizationID: "Original-Organization", keyID: "Original-Key", limit: 2}
}

func organizationAPIKeyMetadataOperations() []struct {
	name string
	send func(testing.TB, context.Context, organizationAPIKeyMetadataInput) (*http.Response, error)
} {
	return []struct {
		name string
		send func(testing.TB, context.Context, organizationAPIKeyMetadataInput) (*http.Response, error)
	}{
		{"get", func(owner testing.TB, ctx context.Context, r organizationAPIKeyMetadataInput) (*http.Response, error) {
			return identitytest.IdentitytestOrganizationAPIKeyGet(owner, ctx, identitytest.OrganizationAPIKeyGetRequest{Client: r.client, Origin: r.origin, Bearer: r.bearer, OrganizationID: r.organizationID, KeyID: r.keyID})
		}},
		{"list", func(owner testing.TB, ctx context.Context, r organizationAPIKeyMetadataInput) (*http.Response, error) {
			return identitytest.IdentitytestOrganizationAPIKeyList(owner, ctx, identitytest.OrganizationAPIKeyListRequest{Client: r.client, Origin: r.origin, Bearer: r.bearer, OrganizationID: r.organizationID, Limit: r.limit, Cursor: r.cursor})
		}},
	}
}
