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

const previewOrigin = "https://identity.example"
const previewPath = "/oauth2/preview/complete"

func TestIdentitytestOAuthProxyPreviewOriginalBrowserOperations(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.Host != "identity.example" || r.Header.Get("Origin") != previewOrigin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != "" || r.Header.Get("Idempotency-Key") != "" || r.URL.RawQuery != "" || r.Referer() != "" {
			t.Error("preview request changed selected authority or sent ambient metadata")
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
		if err != nil {
			t.Error("read preview request")
			return
		}
		switch r.URL.Path {
		case "/v1/session/preauth-issue":
			if string(body) != `{"method":"oauth-proxy","remember":false}` {
				t.Error("preview preauth changed the original remember choice")
			}
			http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-preview-flow", Secure: true, HttpOnly: true, Path: "/"})
			_, _ = io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
		case previewPath:
			cookie, cookieErr := r.Cookie("__Host-identity_flow")
			if string(body) != `{"flow":"`+loginFlow+`","envelope":"AQID"}` || cookieErr != nil || cookie.Value != "synthetic-preview-flow" {
				t.Error("preview handoff lost original flow, fragment or browser custody")
			}
			http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "synthetic-native-session", Secure: true, HttpOnly: true, Path: "/"})
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Error("preview helper visited a provider, production callback or another endpoint")
		}
	}))
	t.Cleanup(server.Close)
	login := passwordLoginRequest(t, server)
	originalTransport, originalJar := login.Client.Transport, login.Client.Jar
	remember := false
	response, err := identitytest.IdentitytestOAuthProxyPreviewPreauth(t, t.Context(), identitytest.OAuthProxyPreviewPreauthRequest{Client: login.Client, Origin: server.URL, PreviewOrigin: previewOrigin, Remember: &remember})
	if err != nil || response == nil {
		t.Fatal("original preview preauth failed", err)
	}
	var issued struct {
		Issued bool                          `json:"issued"`
		FlowID identity.PreAuthTransactionID `json:"flowID"`
	}
	err = json.NewDecoder(response.Body).Decode(&issued)
	_ = response.Body.Close()
	if err != nil || !issued.Issued || issued.FlowID != loginFlow || calls.Load() != 1 || len(response.Cookies()) != 1 {
		t.Fatal("preauth did not preserve the native first response")
	}
	// The native trusted Start and provider/production callbacks belong between
	// these operations; this transport test does not synthesize that authority.
	response, err = identitytest.IdentitytestOAuthProxyPreviewHandoff(t, t.Context(), identitytest.OAuthProxyPreviewHandoffRequest{Client: login.Client, Origin: server.URL, PreviewOrigin: previewOrigin, FlowID: issued.FlowID, Location: previewOrigin + previewPath + "#identity-proxy-v1." + string(issued.FlowID) + ".AQID"})
	if err != nil || response == nil {
		t.Fatal("original preview handoff failed", err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || len(body) != 0 || response.StatusCode != http.StatusNoContent || calls.Load() != 2 || len(response.Cookies()) != 1 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.GetBody != nil || response.Request.URL.String() != server.URL+previewPath {
		t.Fatal("handoff changed the original native response or retried")
	}
	u, _ := url.Parse(server.URL)
	if login.Client.Transport != originalTransport || login.Client.Jar != originalJar || len(originalJar.Cookies(u)) != 2 {
		t.Fatalf("preview helper changed browser custody: transport same=%t jar same=%t physical cookie count=%d", login.Client.Transport == originalTransport, login.Client.Jar == originalJar, len(originalJar.Cookies(u)))
	}
}

func TestIdentitytestOAuthProxyPreviewPreauthRememberChoice(t *testing.T) {
	for _, choice := range []struct {
		name, member string
		remember     *bool
	}{
		{"default", "", nil}, {"browser", `,"remember":false`, new(false)}, {"persistent", `,"remember":true`, new(true)},
	} {
		t.Run(choice.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if string(body) != `{"method":"oauth-proxy"`+choice.member+`}` {
					t.Error("preview preauth normalized the caller choice")
				}
				w.WriteHeader(http.StatusForbidden)
			}))
			t.Cleanup(server.Close)
			login := passwordLoginRequest(t, server)
			response, err := identitytest.IdentitytestOAuthProxyPreviewPreauth(t, t.Context(), identitytest.OAuthProxyPreviewPreauthRequest{Client: login.Client, Origin: server.URL, PreviewOrigin: previewOrigin, Remember: choice.remember})
			if err != nil || response == nil || response.StatusCode != http.StatusForbidden {
				t.Fatal("preauth translated native denial", err)
			}
			_ = response.Body.Close()
		})
	}
}

func TestIdentitytestOAuthProxyPreviewReturnsUnreadNativeHandoff(t *testing.T) {
	for _, status := range []int{204, 400, 403, 429, 503, 303, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", "https://provider.example/authorize")
				w.Header().Set("X-Native-Outcome", "retained")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					if status != 204 {
						_, _ = io.WriteString(w, "native-body")
					}
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			request := oauthProxyPreviewHandoffRequest(t, server)
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("preview invoked caller redirect policy")
				return nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := identitytest.IdentitytestOAuthProxyPreviewHandoff(t, ctx, request)
			close(release)
			if err != nil || response == nil {
				t.Fatal("preview consumed native body before returning", err)
			}
			body, readErr := io.ReadAll(response.Body)
			_ = response.Body.Close()
			want := "native-body"
			if status == 204 {
				want = ""
			}
			deadline, _ := response.Request.Context().Deadline()
			wantDeadline, _ := ctx.Deadline()
			if readErr != nil || string(body) != want || response.StatusCode != status || calls.Load() != 1 || response.Header.Get("X-Native-Outcome") != "retained" || !deadline.Equal(wantDeadline) {
				t.Fatal("preview reclassified response, redirected or lost deadline")
			}
		})
	}
}

func TestIdentitytestOAuthProxyPreviewRejectsIncompleteHandoffBeforeIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.OAuthProxyPreviewHandoffRequest)
	}{
		{"missing flow", func(r *identitytest.OAuthProxyPreviewHandoffRequest) { r.FlowID = "" }},
		{"missing original location", func(r *identitytest.OAuthProxyPreviewHandoffRequest) { r.Location = "" }},
		{"another original flow", func(r *identitytest.OAuthProxyPreviewHandoffRequest) { r.FlowID = "AAAAAAAAAAAAAAAAAAAAAg" }},
		{"different configured origin", func(r *identitytest.OAuthProxyPreviewHandoffRequest) { r.PreviewOrigin = "https://other.example" }},
		{"unbounded envelope", func(r *identitytest.OAuthProxyPreviewHandoffRequest) {
			r.Location = previewOrigin + previewPath + "#identity-proxy-v1." + loginFlow + "." + strings.Repeat("A", 10924)
		}},
		{"missing browser", func(r *identitytest.OAuthProxyPreviewHandoffRequest) { r.Client.Jar = nil }},
		{"missing client", func(r *identitytest.OAuthProxyPreviewHandoffRequest) { r.Client = nil }},
		{"missing origin", func(r *identitytest.OAuthProxyPreviewHandoffRequest) { r.Origin = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := oauthProxyPreviewHandoffRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestOAuthProxyPreviewHandoff(t, t.Context(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) || calls.Load() != 0 {
				t.Fatal("incomplete original handoff entered IO")
			}
		})
	}
}

func TestIdentitytestOAuthProxyPreviewCancellationAndCustody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("canceled preview made a request") }))
	t.Cleanup(server.Close)
	request := oauthProxyPreviewHandoffRequest(t, server)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	response, err := identitytest.IdentitytestOAuthProxyPreviewHandoff(t, ctx, request)
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("preview lost caller cancellation")
	}
	for _, custody := range []any{request, identitytest.OAuthProxyPreviewPreauthRequest{Client: request.Client, Origin: request.Origin, PreviewOrigin: request.PreviewOrigin}} {
		if strings.Contains(fmt.Sprintf("%+v %#v", custody, custody), "identity.example") {
			t.Fatal("preview diagnostics disclosed borrowed custody")
		}
		if _, err := json.Marshal(custody); err == nil {
			t.Fatal("preview custody allowed implicit serialization")
		}
		if _, err := custody.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil {
			t.Fatal("preview custody allowed implicit text serialization")
		}
	}
}

func oauthProxyPreviewHandoffRequest(t testing.TB, server *httptest.Server) identitytest.OAuthProxyPreviewHandoffRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	return identitytest.OAuthProxyPreviewHandoffRequest{Client: login.Client, Origin: server.URL, PreviewOrigin: previewOrigin, FlowID: loginFlow, Location: previewOrigin + previewPath + "#identity-proxy-v1." + loginFlow + ".AQID"}
}
