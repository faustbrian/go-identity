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

func TestIdentitytestOrganizationActiveSelectionPreservesExactNativeIntent(t *testing.T) {
	for _, intent := range []struct {
		name, organizationID string
	}{
		{"get", ""},
		{"set original ID", "Original/Org?Ü&=+%"},
		{"set maximum ID", strings.Repeat("o", 128)},
		{"set literal null ID", "null"},
		{"clear", ""},
	} {
		t.Run(intent.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				body, err := io.ReadAll(r.Body)
				if err != nil || r.URL.RawQuery != "" || r.URL.ForceQuery || r.Header.Get("Authorization") != "Bearer "+organizationCreateBearer || len(r.Header.Values("Authorization")) != 1 || len(r.Cookies()) != 0 || len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("X-CSRF-Token")) != 0 {
					t.Error("active selection changed original bearer custody or introduced query/browser authority")
				}
				if intent.name == "get" {
					if r.Method != http.MethodGet || r.URL.Path != "/v1/organization/active-get" || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Type")) != 0 || len(r.Header.Values("Idempotency-Key")) != 0 {
						t.Error("active get changed the bodyless native read")
					}
				} else {
					if r.Method != http.MethodPost || r.URL.Path != "/v1/organization/active-set" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Idempotency-Key") != "original-selection-key" || len(r.Header.Values("Idempotency-Key")) != 1 {
						t.Error("active set changed the native mutation or original request key")
					}
					var fields map[string]json.RawMessage
					if json.Unmarshal(body, &fields) != nil || len(fields) != 1 || fields["organizationID"] == nil {
						t.Error("active set did not send exactly organizationID")
					} else if intent.name == "clear" {
						if string(fields["organizationID"]) != "null" {
							t.Error("explicit clear was not native JSON null")
						}
					} else {
						var id string
						if json.Unmarshal(fields["organizationID"], &id) != nil || id != intent.organizationID {
							t.Error("active set normalized or replaced the original organization ID")
						}
					}
				}
				_, _ = io.WriteString(w, `{"native":"unchanged"}`)
			}))
			t.Cleanup(server.Close)
			request := organizationActiveSelectionRequest(t, server)
			if intent.name == "clear" {
				request.selection = identitytest.ClearOrganizationActiveSelection()
			} else if intent.name != "get" {
				var err error
				request.selection, err = identitytest.NewOrganizationActiveSelection(intent.organizationID)
				if err != nil {
					t.Fatal("original native selection ID was rejected")
				}
			}
			operation := organizationActiveSelectionOperations()[1]
			if intent.name == "get" {
				operation = organizationActiveSelectionOperations()[0]
			}
			response, err := operation.send(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("finite active-selection request failed")
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if readErr != nil || string(body) != `{"native":"unchanged"}` || calls.Load() != 1 || request.requestKey != "original-selection-key" || response.Request.GetBody != nil {
				t.Fatal("active selection consumed native response, changed key or enabled body replay")
			}
		})
	}
}

func TestIdentitytestOrganizationActiveSelectionPreservesUnreadNativeResponses(t *testing.T) {
	for _, operation := range organizationActiveSelectionOperations() {
		t.Run(operation.name, func(t *testing.T) {
			for _, status := range []int{200, 400, 403, 404, 405, 409, 421, 429, 503, 307, 308} {
				t.Run(fmt.Sprint(status), func(t *testing.T) {
					var calls atomic.Int32
					release := make(chan struct{})
					const body = `{"selected":false,"organization":null,"native":"unchanged"}`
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
					request := organizationActiveSelectionRequest(t, server)
					jar := &organizationCreateObservedJar{}
					request.client.Jar = jar
					transport := request.client.Transport
					request.client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
					ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
					defer cancel()
					response, err := operation.send(t, ctx, request)
					close(release)
					if err != nil || response == nil {
						t.Fatal("active selection read the withheld body or rejected native response status")
					}
					deadline, bounded := response.Request.Context().Deadline()
					originalDeadline, _ := ctx.Deadline()
					read, readErr := io.ReadAll(response.Body)
					_ = response.Body.Close()
					if readErr != nil || string(read) != body || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 || response.Request.URL.Host != strings.TrimPrefix(server.URL, "https://") || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
						t.Fatal("active selection reconstructed, interpreted or redirected the native response")
					}
					if !bounded || !deadline.Equal(originalDeadline) || calls.Load() != 1 || jar.reads.Load() != 0 || jar.writes.Load() != 0 || request.client.Jar != jar || request.client.Transport != transport || request.client.Timeout != 0 {
						t.Fatal("active selection lost bounded independent IO or accessed caller cookie/client custody")
					}
				})
			}
		})
	}
}

func TestIdentitytestOrganizationActiveSelectionGetUsesOneHTTP1Connection(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		_, _ = io.WriteString(w, `{"selected":false}`)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	request := organizationActiveSelectionRequest(t, server)
	original := request.client.Transport.(*http.Transport)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	original.Protocols = protocols
	for i := int32(1); i <= 2; i++ {
		response, err := identitytest.IdentitytestOrganizationActiveGet(t, t.Context(), identitytest.OrganizationActiveGetRequest{Client: request.client, Origin: request.origin, Bearer: request.bearer})
		if response != nil {
			_ = response.Body.Close()
		}
		if err != nil || response == nil || response.ProtoMajor != 1 || calls.Load() != i {
			t.Fatal("active selection read did not use one verified HTTP/1 request", err)
		}
	}
	if original.Protocols != protocols || !protocols.HTTP1() || protocols.HTTP2() || request.client.Transport != original || len(original.TLSNextProto) != 0 {
		t.Fatal("active selection mutated caller-owned protocol configuration")
	}
	for _, profile := range []struct{ http1, force bool }{{true, false}, {false, false}, {false, true}} {
		request = organizationActiveSelectionRequest(t, server)
		original = request.client.Transport.(*http.Transport)
		original.ForceAttemptHTTP2 = profile.force
		if !profile.force {
			original.Protocols = new(http.Protocols)
			original.Protocols.SetHTTP1(profile.http1)
			original.Protocols.SetHTTP2(true)
		}
		before := original.Protocols
		response, err := identitytest.IdentitytestOrganizationActiveGet(t, t.Context(), identitytest.OrganizationActiveGetRequest{Client: request.client, Origin: request.origin, Bearer: request.bearer})
		if response != nil {
			_ = response.Body.Close()
		}
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 2 || original.Protocols != before || len(original.TLSNextProto) != 0 {
			t.Fatal("active selection read initialized or overrode a caller's HTTP/2 transport")
		}
	}
}

func TestIdentitytestOrganizationActiveSelectionRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, operation := range organizationActiveSelectionOperations() {
		t.Run(operation.name, func(t *testing.T) {
			type inputChange struct {
				name   string
				change func(*organizationActiveSelectionInput)
			}
			cases := []inputChange{
				{"no bearer", func(r *organizationActiveSelectionInput) { r.bearer = "" }},
				{"prefixed bearer", func(r *organizationActiveSelectionInput) { r.bearer = "Bearer " + r.bearer }},
				{"no client", func(r *organizationActiveSelectionInput) { r.client = nil }},
				{"default transport", func(r *organizationActiveSelectionInput) { r.client.Transport = nil }},
				{"custom transport", func(r *organizationActiveSelectionInput) { r.client.Transport = loginUnsafeTransport{} }},
				{"unverified TLS", func(r *organizationActiveSelectionInput) {
					r.client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
				}},
				{"proxy", func(r *organizationActiveSelectionInput) {
					r.client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
				}},
				{"foreign origin", func(r *organizationActiveSelectionInput) { r.origin = "https://private.invalid:8443" }},
				{"HTTP origin", func(r *organizationActiveSelectionInput) { r.origin = strings.Replace(r.origin, "https:", "http:", 1) }},
				{"origin path", func(r *organizationActiveSelectionInput) { r.origin += "/" }},
				{"origin query", func(r *organizationActiveSelectionInput) { r.origin += "?private=1" }},
			}
			if operation.name == "set" {
				cases = append(cases,
					inputChange{"zero selection is not clear", func(r *organizationActiveSelectionInput) { r.selection = identitytest.OrganizationActiveSelection{} }},
					inputChange{"absent request key", func(r *organizationActiveSelectionInput) { r.requestKey = "" }},
				)
			}
			for _, test := range cases {
				t.Run(test.name, func(t *testing.T) {
					request := organizationActiveSelectionRequest(t, server)
					test.change(&request)
					response, err := operation.send(t, t.Context(), request)
					if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid || strings.Contains(err.Error(), "private") {
						t.Fatal("invalid active selection input was not safely rejected")
					}
				})
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid active selection reached the network")
	}
}

func TestOrganizationActiveSelectionRequiresOriginalNonemptyID(t *testing.T) {
	for _, id := range []string{"", strings.Repeat("o", 129), "private\xff", "private organization", "private\x7f"} {
		selection, err := identitytest.NewOrganizationActiveSelection(id)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || selection != (identitytest.OrganizationActiveSelection{}) || strings.Contains(err.Error(), "private") {
			t.Fatal("invalid original ID became a usable set or clear intent")
		}
	}
}

func TestIdentitytestOrganizationActiveSelectionRequiresLifecycleAndPreservesCancellation(t *testing.T) {
	for _, operation := range organizationActiveSelectionOperations() {
		t.Run(operation.name, func(t *testing.T) {
			var absent *testing.T
			for _, owner := range []testing.TB{nil, absent} {
				response, err := operation.send(owner, context.Background(), organizationActiveSelectionInput{})
				if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
					t.Fatal("active selection accepted absent test ownership")
				}
			}
			response, err := operation.send(t, nil, organizationActiveSelectionInput{})
			if _, invalid := errors.AsType[identity.InvalidInputError](err); response != nil || !invalid {
				t.Fatal("active selection accepted absent context ownership")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			response, err = operation.send(t, ctx, organizationActiveSelectionInput{})
			if response != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("active selection lost original cancellation")
			}
			ctx, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
			defer stop()
			response, err = operation.send(t, ctx, organizationActiveSelectionInput{})
			if response != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("active selection lost original expired deadline")
			}
		})
	}
}

func TestIdentitytestOrganizationActiveSelectionResponseCleanupAndDeadlines(t *testing.T) {
	for _, operation := range organizationActiveSelectionOperations() {
		t.Run(operation.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.(http.Flusher).Flush()
				wait, stop := context.WithTimeout(r.Context(), 2*time.Second)
				defer stop()
				<-wait.Done()
				if r.Context().Err() == nil {
					t.Error("active selection fixture timed out waiting for response cleanup")
				}
			}))
			t.Cleanup(server.Close)
			for _, timeout := range []time.Duration{0, time.Second} {
				var response *http.Response
				t.Run(fmt.Sprint(timeout), func(t *testing.T) {
					request := organizationActiveSelectionRequest(t, server)
					request.client.Timeout = timeout
					var err error
					response, err = operation.send(t, context.Background(), request)
					if err != nil || response == nil || response.Request.Context().Err() != nil {
						t.Fatal("active selection canceled caller-owned body early")
					}
					deadline, bounded := response.Request.Context().Deadline()
					maximum := 8 * time.Second
					if timeout > 0 {
						maximum = timeout
					}
					if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > maximum || request.client.Timeout != timeout {
						t.Fatal("active selection lost its toolkit/client bound or mutated caller timeout")
					}
				})
				if response == nil || response.Request.Context().Err() == nil {
					t.Fatal("test cleanup did not cancel active selection IO")
				}
				if _, err := response.Body.Read(make([]byte, 1)); err == nil {
					t.Fatal("test cleanup did not close active selection response")
				}
			}
		})
	}
}

func TestIdentitytestOrganizationActiveSelectionPreservesInFlightCancellation(t *testing.T) {
	for _, operation := range organizationActiveSelectionOperations() {
		t.Run(operation.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				// net/http cannot monitor peer closure while a POST body remains
				// unread. Consume this bounded fixture body before canceling.
				n, err := io.Copy(io.Discard, io.LimitReader(r.Body, 1025))
				if err != nil || n > 1024 {
					t.Error("could not consume the bounded active selection fixture body")
					return
				}
				cancel()
				wait, stop := context.WithTimeout(r.Context(), 2*time.Second)
				defer stop()
				<-wait.Done()
				if r.Context().Err() == nil {
					t.Error("active selection fixture timed out waiting for request cancellation")
				}
			}))
			t.Cleanup(server.Close)
			response, err := operation.send(t, ctx, organizationActiveSelectionRequest(t, server))
			if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != 1 {
				t.Fatal("active selection lost in-flight cancellation")
			}
		})
	}
}

func TestIdentitytestOrganizationActiveSelectionDoesNotReplayUncertainRequest(t *testing.T) {
	for _, operation := range organizationActiveSelectionOperations() {
		t.Run(operation.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("could not exercise uncertain active selection request")
					return
				}
				_ = connection.Close()
			}))
			t.Cleanup(server.Close)
			request := organizationActiveSelectionRequest(t, server)
			response, err := operation.send(t, t.Context(), request)
			if _, unavailable := errors.AsType[identity.UnavailableError](err); response != nil || !unavailable || calls.Load() != 1 || strings.Contains(err.Error(), organizationCreateBearer) || strings.Contains(err.Error(), server.URL) || request.requestKey != "original-selection-key" {
				t.Fatal("uncertain active selection repeated IO, lost original key or disclosed request custody")
			}
		})
	}
}

func TestOrganizationActiveSelectionRequestsRedactFormattingAndSerialization(t *testing.T) {
	selection, err := identitytest.NewOrganizationActiveSelection("private-organization")
	if err != nil {
		t.Fatal("selection fixture failed")
	}
	get := identitytest.OrganizationActiveGetRequest{Origin: "https://private.invalid:8443", Bearer: "private-bearer"}
	set := identitytest.OrganizationActiveSetRequest{Origin: get.Origin, Bearer: get.Bearer, Selection: selection, RequestKey: "private-key"}
	for _, request := range []interface{ MarshalText() ([]byte, error) }{get, &get, set, &set, selection, &selection} {
		for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request)} {
			if strings.Contains(printed, "private") {
				t.Fatal("active selection formatting disclosed private inputs")
			}
		}
		if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("active selection allowed implicit JSON export")
		}
		if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
			t.Fatal("active selection allowed implicit text export")
		}
	}
}

type organizationActiveSelectionInput struct {
	client                     *http.Client
	origin, bearer, requestKey string
	selection                  identitytest.OrganizationActiveSelection
}

func organizationActiveSelectionRequest(t testing.TB, server *httptest.Server) organizationActiveSelectionInput {
	t.Helper()
	base := organizationCreateRequest(t, server)
	selection, err := identitytest.NewOrganizationActiveSelection("Original-Organization")
	if err != nil {
		t.Fatal("selection fixture failed")
	}
	return organizationActiveSelectionInput{client: base.Client, origin: base.Origin, bearer: base.Bearer, requestKey: "original-selection-key", selection: selection}
}

func organizationActiveSelectionOperations() []struct {
	name string
	send func(testing.TB, context.Context, organizationActiveSelectionInput) (*http.Response, error)
} {
	return []struct {
		name string
		send func(testing.TB, context.Context, organizationActiveSelectionInput) (*http.Response, error)
	}{
		{"get", func(owner testing.TB, ctx context.Context, r organizationActiveSelectionInput) (*http.Response, error) {
			return identitytest.IdentitytestOrganizationActiveGet(owner, ctx, identitytest.OrganizationActiveGetRequest{Client: r.client, Origin: r.origin, Bearer: r.bearer})
		}},
		{"set", func(owner testing.TB, ctx context.Context, r organizationActiveSelectionInput) (*http.Response, error) {
			return identitytest.IdentitytestOrganizationActiveSet(owner, ctx, identitytest.OrganizationActiveSetRequest{Client: r.client, Origin: r.origin, Bearer: r.bearer, Selection: r.selection, RequestKey: r.requestKey})
		}},
	}
}
