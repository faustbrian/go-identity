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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const deviceAuthorizationCode = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"

func TestIdentitytestOAuthDeviceAuthorizationPreservesPublicWireAndNativeResponse(t *testing.T) {
	for _, operation := range []string{"issue", "poll"} {
		for _, status := range []int{200, 400, 401, 429, 503, 307} {
			t.Run(fmt.Sprintf("%s/%d", operation, status), func(t *testing.T) {
				var calls atomic.Int32
				payload := `{"native":"` + strings.Repeat("x", 20000) + `"}`
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					path := "/oauth2/device_authorization"
					form := url.Values{"client_id": {"reference-device"}, "scope": {"identity:write identity:read+&=%"}, "resource": {"https://resource.example:8443"}}
					if operation == "poll" {
						path = "/oauth2/token"
						form = url.Values{"client_id": {"reference-device"}, "grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {deviceAuthorizationCode}}
					}
					wire, err := io.ReadAll(r.Body)
					if err != nil || string(wire) != form.Encode() || r.Method != http.MethodPost || r.URL.Path != path || r.URL.RawQuery != "" ||
						r.Host != "127.0.0.1:12345" || r.Header.Get("Origin") != "https://127.0.0.1:12345" ||
						r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.ProtoMajor != 1 ||
						r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-CSRF-Token") != "" || len(r.Cookies()) != 0 {
						t.Error("device client changed exact public-none request custody")
					}
					w.Header().Set("Location", "https://foreign.invalid/device")
					w.Header().Set("X-Native-Outcome", "retained")
					http.SetCookie(w, &http.Cookie{Name: "unexpected", Value: "synthetic", Secure: true})
					w.WriteHeader(status)
					_, _ = io.WriteString(w, payload)
				}))
				t.Cleanup(server.Close)
				issue, poll := oauthDeviceAuthorizationRequests(t, server)
				jar := &organizationCreateObservedJar{}
				issue.Client.Jar = jar
				issue.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("borrowed redirect policy called"); return nil }
				originalTransport := issue.Client.Transport
				var response *http.Response
				var err error
				if operation == "issue" {
					response, err = identitytest.IdentitytestOAuthDeviceAuthorization(t, t.Context(), issue)
				} else {
					response, err = identitytest.IdentitytestOAuthDevicePoll(t, t.Context(), poll)
				}
				if err != nil || response == nil {
					t.Fatal("device client failed to return native response")
				}
				defer response.Body.Close()
				wire, err := io.ReadAll(response.Body)
				deadline, bounded := response.Request.Context().Deadline()
				if err != nil || string(wire) != payload || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || len(response.Cookies()) != 1 ||
					response.Request.GetBody != nil || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || calls.Load() != 1 ||
					response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("device client consumed, reclassified, redirected or unbounded native response")
				}
				if jar.reads.Load() != 0 || jar.writes.Load() != 0 || issue.Client.Jar != jar || issue.Client.Transport != originalTransport || issue.Client.Timeout != 0 {
					t.Fatal("device client accessed browser custody or mutated borrowed configuration")
				}
			})
		}
	}
}

func TestIdentitytestOAuthDeviceAuthorizationLeavesTimingAndRepetitionToCaller(t *testing.T) {
	for _, native := range []string{"authorization_pending", "slow_down", "access_denied", "expired_token"} {
		t.Run(native, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.ParseForm() != nil || r.PostForm.Get("device_code") != deviceAuthorizationCode || len(r.PostForm) != 3 {
					t.Error("explicit poll changed the original device code or selected extra state")
				}
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"`+native+`"}`)
			}))
			t.Cleanup(server.Close)
			_, poll := oauthDeviceAuthorizationRequests(t, server)
			for attempt := int32(1); attempt <= 2; attempt++ {
				response, err := identitytest.IdentitytestOAuthDevicePoll(t, t.Context(), poll)
				if err != nil || response == nil {
					t.Fatal("explicit poll did not complete")
				}
				wire, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || string(wire) != `{"error":"`+native+`"}` || calls.Load() != attempt || response.Header.Get("Retry-After") != "60" {
					t.Fatal("helper substituted poll policy, consumed native outcome or retried")
				}
			}
		})
	}
}

func TestIdentitytestOAuthDeviceAuthorizationOptionalIssueFieldsRemainUnselected(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ParseForm() != nil || !reflect.DeepEqual(r.PostForm, url.Values{"client_id": {"reference-device"}}) {
			t.Error("empty optional issue fields invented scope or resource selection")
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)
	issue, _ := oauthDeviceAuthorizationRequests(t, server)
	issue.Scope, issue.Resource = "", ""
	response, err := identitytest.IdentitytestOAuthDeviceAuthorization(t, t.Context(), issue)
	if err != nil || response == nil {
		t.Fatal("unselected optional native fields rejected")
	}
	_ = response.Body.Close()
}

func TestIdentitytestOAuthDeviceAuthorizationPreservesBorrowedProtocolSelection(t *testing.T) {
	for _, operation := range []string{"issue", "poll"} {
		for _, mode := range []string{"default", "http1", "forced-http2", "http2"} {
			t.Run(operation+"/"+mode, func(t *testing.T) {
				var calls atomic.Int32
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.WriteHeader(http.StatusBadRequest)
				}))
				t.Cleanup(server.Close)
				issue, poll := oauthDeviceAuthorizationRequests(t, server)
				transport := issue.Client.Transport.(*http.Transport)
				transport.ForceAttemptHTTP2 = mode == "forced-http2"
				if mode == "http1" || mode == "http2" {
					transport.Protocols = new(http.Protocols)
					transport.Protocols.SetHTTP1(true)
					transport.Protocols.SetHTTP2(mode == "http2")
				}
				protocols, tlsConfig, http2 := transport.Protocols, transport.TLSClientConfig, transport.HTTP2
				nextProtos := slices.Clone(tlsConfig.NextProtos)
				for range 2 {
					var response *http.Response
					var err error
					if operation == "issue" {
						response, err = identitytest.IdentitytestOAuthDeviceAuthorization(t, t.Context(), issue)
					} else {
						response, err = identitytest.IdentitytestOAuthDevicePoll(t, t.Context(), poll)
					}
					if response != nil {
						_ = response.Body.Close()
					}
					if mode == "forced-http2" || mode == "http2" {
						if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
							t.Fatal("device helper initialized an unsupported borrowed transport")
						}
					} else if err != nil || response == nil || response.StatusCode != http.StatusBadRequest {
						t.Fatal("device helper rejected repeatable HTTP/1 transport")
					}
					if transport.Protocols != protocols || transport.TLSClientConfig != tlsConfig || transport.HTTP2 != http2 || transport.TLSNextProto != nil || !slices.Equal(tlsConfig.NextProtos, nextProtos) {
						t.Fatal("device helper mutated borrowed transport configuration")
					}
				}
			})
		}
	}
}

func TestIdentitytestOAuthDeviceAuthorizationRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name string
		edit func(*identitytest.OAuthDeviceAuthorizationRequest)
	}{
		{"missing client", func(r *identitytest.OAuthDeviceAuthorizationRequest) { r.Client = nil }},
		{"unverified TLS", func(r *identitytest.OAuthDeviceAuthorizationRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"missing roots", func(r *identitytest.OAuthDeviceAuthorizationRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"proxy", func(r *identitytest.OAuthDeviceAuthorizationRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"remote origin", func(r *identitytest.OAuthDeviceAuthorizationRequest) { r.Origin = "https://external.invalid:443" }},
		{"remote issuer", func(r *identitytest.OAuthDeviceAuthorizationRequest) {
			r.ReferenceOrigin = "https://external.invalid:443"
		}},
		{"issuer path", func(r *identitytest.OAuthDeviceAuthorizationRequest) { r.ReferenceOrigin += "/" }},
		{"missing client ID", func(r *identitytest.OAuthDeviceAuthorizationRequest) { r.ClientID = "" }},
		{"oversized client ID", func(r *identitytest.OAuthDeviceAuthorizationRequest) { r.ClientID = strings.Repeat("c", 129) }},
		{"invalid client ID", func(r *identitytest.OAuthDeviceAuthorizationRequest) { r.ClientID = "client id" }},
		{"oversized scope", func(r *identitytest.OAuthDeviceAuthorizationRequest) { r.Scope = strings.Repeat("s", 4097) }},
		{"oversized resource", func(r *identitytest.OAuthDeviceAuthorizationRequest) { r.Resource = strings.Repeat("r", 4097) }},
		{"oversized encoded form", func(r *identitytest.OAuthDeviceAuthorizationRequest) {
			r.Scope, r.Resource = strings.Repeat("%", 4096), strings.Repeat("%", 4096)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			issue, _ := oauthDeviceAuthorizationRequests(t, server)
			test.edit(&issue)
			response, err := identitytest.IdentitytestOAuthDeviceAuthorization(t, t.Context(), issue)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
				t.Fatal("invalid issue input was not safely rejected")
			}
			poll := identitytest.OAuthDevicePollRequest{Client: issue.Client, Origin: issue.Origin, ReferenceOrigin: issue.ReferenceOrigin, ClientID: issue.ClientID, DeviceCode: deviceAuthorizationCode}
			if test.name == "oversized scope" || test.name == "oversized resource" || test.name == "oversized encoded form" {
				return
			}
			response, err = identitytest.IdentitytestOAuthDevicePoll(t, t.Context(), poll)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
				t.Fatal("invalid poll input was not safely rejected")
			}
		})
	}
	for _, code := range []string{"", strings.Repeat("A", 42), strings.Repeat("A", 42) + "B"} {
		_, poll := oauthDeviceAuthorizationRequests(t, server)
		poll.DeviceCode = code
		response, err := identitytest.IdentitytestOAuthDevicePoll(t, t.Context(), poll)
		if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
			t.Fatal("noncanonical original device code was not safely rejected")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid device inputs reached the network")
	}
}

func TestIdentitytestOAuthDeviceAuthorizationDoesNotRepeatUncertainSubmission(t *testing.T) {
	for _, operation := range []string{"issue", "poll"} {
		t.Run(operation, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("uncertain submission fixture unavailable")
					return
				}
				_ = connection.Close()
			}))
			t.Cleanup(server.Close)
			issue, poll := oauthDeviceAuthorizationRequests(t, server)
			var response *http.Response
			var err error
			if operation == "issue" {
				response, err = identitytest.IdentitytestOAuthDeviceAuthorization(t, t.Context(), issue)
			} else {
				response, err = identitytest.IdentitytestOAuthDevicePoll(t, t.Context(), poll)
			}
			if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil || calls.Load() != 1 || strings.Contains(err.Error(), deviceAuthorizationCode) || strings.Contains(err.Error(), "127.0.0.1") {
				t.Fatal("uncertain device request was repeated or disclosed custody")
			}
		})
	}
}

func TestIdentitytestOAuthDeviceAuthorizationPreservesEarlierCancellation(t *testing.T) {
	// The handler holds the body open until cleanup. Returning on its own
	// request's cancellation could end the body cleanly before the client's
	// read observed its deadline, so the read would race the server.
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			<-release
		}
	}))
	t.Cleanup(server.Close)
	t.Cleanup(func() { close(release) })
	issue, poll := oauthDeviceAuthorizationRequests(t, server)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestOAuthDeviceAuthorization(t, ctx, issue); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("issue lost preexisting cancellation")
	}
	if response, err := identitytest.IdentitytestOAuthDevicePoll(t, ctx, poll); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("poll lost preexisting cancellation")
	}
	ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	response, err := identitytest.IdentitytestOAuthDevicePoll(t, ctx, poll)
	if err != nil || response == nil {
		t.Fatal("poll did not return unread native response before deadline")
	}
	defer response.Body.Close()
	if _, err := io.ReadAll(response.Body); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("poll response read outlived caller deadline", err)
	}
}

func TestIdentitytestOAuthDeviceAuthorizationCleanupOwnsOutstandingResponse(t *testing.T) {
	for _, operation := range []string{"issue", "poll"} {
		t.Run(operation, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			var response *http.Response
			t.Run("owner", func(t *testing.T) {
				issue, poll := oauthDeviceAuthorizationRequests(t, server)
				var err error
				if operation == "issue" {
					response, err = identitytest.IdentitytestOAuthDeviceAuthorization(t, t.Context(), issue)
				} else {
					response, err = identitytest.IdentitytestOAuthDevicePoll(t, t.Context(), poll)
				}
				if err != nil || response == nil {
					t.Fatal("owner could not acquire outstanding device response")
				}
			})
			if response == nil || response.Request.Context().Err() == nil {
				t.Fatal("owner cleanup left device IO alive")
			}
			if _, err := response.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("owner cleanup did not close unread device response")
			}
		})
	}
}

func TestIdentitytestOAuthDeviceAuthorizationRedactsRequestCustody(t *testing.T) {
	issue := identitytest.OAuthDeviceAuthorizationRequest{ClientID: "private-client", Scope: "private:scope", Resource: "https://private.invalid"}
	poll := identitytest.OAuthDevicePollRequest{ClientID: "private-client", DeviceCode: deviceAuthorizationCode}
	for _, request := range []any{issue, poll} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			text := fmt.Sprintf(format, request)
			if strings.Contains(text, "private") || strings.Contains(text, deviceAuthorizationCode) {
				t.Fatal("device request formatting disclosed custody")
			}
		}
		if _, err := json.Marshal(request); err == nil {
			t.Fatal("device request JSON serialization accepted")
		}
		if _, err := request.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil {
			t.Fatal("device request text serialization accepted")
		}
	}
}

func oauthDeviceAuthorizationRequests(t testing.TB, server *httptest.Server) (identitytest.OAuthDeviceAuthorizationRequest, identitytest.OAuthDevicePollRequest) {
	t.Helper()
	login := passwordLoginRequest(t, server)
	login.Client.Jar = nil
	issue := identitytest.OAuthDeviceAuthorizationRequest{Client: login.Client, Origin: server.URL, ReferenceOrigin: "https://127.0.0.1:12345", ClientID: "reference-device", Scope: "identity:write identity:read+&=%", Resource: "https://resource.example:8443"}
	poll := identitytest.OAuthDevicePollRequest{Client: issue.Client, Origin: issue.Origin, ReferenceOrigin: issue.ReferenceOrigin, ClientID: issue.ClientID, DeviceCode: deviceAuthorizationCode}
	return issue, poll
}
