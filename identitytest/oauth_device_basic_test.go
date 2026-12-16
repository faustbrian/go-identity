package identitytest_test

import (
	"context"
	"encoding/base64"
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

func TestIdentitytestOAuthDeviceBasicPreservesNativeWireAndResponse(t *testing.T) {
	for _, operation := range []string{"issue", "poll"} {
		for _, status := range []int{200, 400, 401, 429, 503, 307} {
			t.Run(fmt.Sprintf("%s/%d", operation, status), func(t *testing.T) {
				var calls atomic.Int32
				payload := `{"native":"` + strings.Repeat("x", 20000) + `"}`
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					path := "/oauth2/device_authorization"
					form := url.Values{"scope": {"identity:read+&=%"}, "resource": {"https://resource.example"}}
					if operation == "poll" {
						path = "/oauth2/token"
						form = url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {deviceAuthorizationCode}}
					}
					wire, err := io.ReadAll(r.Body)
					expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape("reference-confidential-device")+":"+url.QueryEscape(strings.Repeat("A", 43))))
					if err != nil || string(wire) != form.Encode() || r.Method != http.MethodPost || r.URL.Path != path || r.URL.RawQuery != "" ||
						r.Host != "127.0.0.1:12345" || r.Header.Get("Origin") != "https://127.0.0.1:12345" || r.ProtoMajor != 1 ||
						r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != expectedAuth ||
						r.Header.Get("Idempotency-Key") != "" || r.Header.Get("X-CSRF-Token") != "" || len(r.Cookies()) != 0 {
						t.Error("confidential device changed registered Basic custody or exact native wire")
					}
					w.Header().Set("Location", "https://foreign.invalid/device")
					w.Header().Set("X-Native-Outcome", "retained")
					w.WriteHeader(status)
					_, _ = io.WriteString(w, payload)
				}))
				t.Cleanup(server.Close)
				issue, poll := oauthDeviceBasicRequests(t, server)
				jar := &organizationCreateObservedJar{}
				issue.Client.Jar = jar
				issue.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("borrowed redirect policy called"); return nil }
				originalTransport := issue.Client.Transport
				response, err := oauthDeviceBasicCall(t, t.Context(), operation, issue, poll)
				if err != nil || response == nil {
					t.Fatal("confidential device did not return native response")
				}
				defer response.Body.Close()
				wire, err := io.ReadAll(response.Body)
				deadline, bounded := response.Request.Context().Deadline()
				if err != nil || string(wire) != payload || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" ||
					response.Request.GetBody != nil || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || calls.Load() != 1 ||
					response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("confidential device consumed, reclassified, redirected or unbounded native response")
				}
				if jar.reads.Load() != 0 || jar.writes.Load() != 0 || issue.Client.Jar != jar || issue.Client.Transport != originalTransport || issue.Client.Timeout != 0 {
					t.Fatal("confidential device accessed browser custody or mutated borrowed configuration")
				}
			})
		}
	}
}

func TestIdentitytestOAuthDeviceBasicLeavesOptionalSelectionAndTimingToCaller(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.ParseForm() != nil || r.PostForm.Has("client_id") || r.PostForm.Has("client_secret") || r.PostForm.Has("scope") || r.PostForm.Has("resource") {
			t.Error("confidential device invented optional selection or body credentials")
		}
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"authorization_pending"}`)
	}))
	t.Cleanup(server.Close)
	issue, poll := oauthDeviceBasicRequests(t, server)
	issue.Scope, issue.Resource = "", ""
	for index, operation := range []string{"issue", "poll", "poll"} {
		response, err := oauthDeviceBasicCall(t, t.Context(), operation, issue, poll)
		if err != nil || response == nil {
			t.Fatal("caller-selected attempt failed")
		}
		wire, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || string(wire) != `{"error":"authorization_pending"}` || calls.Load() != int32(index+1) || response.Header.Get("Retry-After") != "60" {
			t.Fatal("helper retried or replaced native poll policy")
		}
	}
}

func TestIdentitytestOAuthDeviceBasicValidationAndCancellation(t *testing.T) {
	for _, operation := range []string{"issue", "poll"} {
		t.Run(operation, func(t *testing.T) {
			issue := identitytest.OAuthDeviceBasicAuthorizationRequest{}
			poll := identitytest.OAuthDeviceBasicPollRequest{}
			response, err := oauthDeviceBasicCall(t, t.Context(), operation, issue, poll)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
				t.Fatal("missing custody accepted")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if response, err := oauthDeviceBasicCall(t, ctx, operation, issue, poll); !errors.Is(err, context.Canceled) || response != nil {
				t.Fatal("original cancellation not preserved")
			}
		})
	}
}

func TestIdentitytestOAuthDeviceBasicOwnerClosesUnreadResponse(t *testing.T) {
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
				issue, poll := oauthDeviceBasicRequests(t, server)
				var err error
				response, err = oauthDeviceBasicCall(t, t.Context(), operation, issue, poll)
				if err != nil || response == nil {
					t.Fatal("owner could not acquire response")
				}
			})
			if response == nil || response.Request.Context().Err() == nil {
				t.Fatal("owner cleanup left IO alive")
			}
			if _, err := response.Body.Read(make([]byte, 1)); err == nil {
				t.Fatal("owner cleanup left body open")
			}
		})
	}
}

func TestIdentitytestOAuthDeviceBasicRedactsCustody(t *testing.T) {
	issue := identitytest.OAuthDeviceBasicAuthorizationRequest{ClientID: "private-client", ClientSecret: "private-secret", Scope: "private:scope"}
	poll := identitytest.OAuthDeviceBasicPollRequest{ClientID: "private-client", ClientSecret: "private-secret", DeviceCode: deviceAuthorizationCode}
	for _, request := range []any{issue, poll} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			text := fmt.Sprintf(format, request)
			if strings.Contains(text, "private") || strings.Contains(text, deviceAuthorizationCode) {
				t.Fatal("formatting disclosed custody")
			}
		}
		if _, err := json.Marshal(request); err == nil {
			t.Fatal("JSON serialization accepted")
		}
		if _, err := request.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil {
			t.Fatal("text serialization accepted")
		}
	}
}

func oauthDeviceBasicCall(t testing.TB, ctx context.Context, operation string, issue identitytest.OAuthDeviceBasicAuthorizationRequest, poll identitytest.OAuthDeviceBasicPollRequest) (*http.Response, error) {
	t.Helper()
	if operation == "issue" {
		return identitytest.IdentitytestOAuthDeviceBasicAuthorization(t, ctx, issue)
	}
	return identitytest.IdentitytestOAuthDeviceBasicPoll(t, ctx, poll)
}

func oauthDeviceBasicRequests(t testing.TB, server *httptest.Server) (identitytest.OAuthDeviceBasicAuthorizationRequest, identitytest.OAuthDeviceBasicPollRequest) {
	t.Helper()
	login := passwordLoginRequest(t, server)
	login.Client.Jar = nil
	issue := identitytest.OAuthDeviceBasicAuthorizationRequest{Client: login.Client, Origin: server.URL, ReferenceOrigin: "https://127.0.0.1:12345", ClientID: "reference-confidential-device", ClientSecret: strings.Repeat("A", 43), Scope: "identity:read+&=%", Resource: "https://resource.example"}
	poll := identitytest.OAuthDeviceBasicPollRequest{Client: issue.Client, Origin: issue.Origin, ReferenceOrigin: issue.ReferenceOrigin, ClientID: issue.ClientID, ClientSecret: issue.ClientSecret, DeviceCode: deviceAuthorizationCode}
	return issue, poll
}
