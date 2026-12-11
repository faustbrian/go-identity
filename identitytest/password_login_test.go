package identitytest_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const loginFlow = "AAAAAAAAAAAAAAAAAAAAAQ"

func TestIdentitytestLoginPreservesRememberChoiceOnBothRequests(t *testing.T) {
	for _, test := range []struct {
		name    string
		present bool
		choice  bool
		member  string
	}{
		{name: "omitted"},
		{name: "browser", present: true, member: `,"remember":false`},
		{name: "persistent", present: true, choice: true, member: `,"remember":true`},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" {
					t.Error("remember choice changed the password request policy")
				}
				body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
				if err != nil {
					t.Error("password request body could not be read")
					return
				}
				switch r.URL.Path {
				case "/v1/session/preauth-issue":
					if string(body) != `{"method":"password"`+test.member+`}` {
						t.Error("preauth changed or omitted the caller's exact remember choice")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-flow-custody", Path: "/", Secure: true, HttpOnly: true})
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
				case "/v1/password/signin":
					want := `{"flowID":"` + loginFlow + `","identifier":"private@example.invalid","password":"synthetic-private-password","callbackURL":"https://` + r.Host + `/confirm"` + test.member + `}`
					cookie, cookieErr := r.Cookie("__Host-identity_flow")
					if string(body) != want || cookieErr != nil || cookie.Value != "synthetic-flow-custody" {
						t.Error("signin changed the original flow or caller's exact remember choice")
					}
					w.WriteHeader(http.StatusAccepted)
					io.WriteString(w, "original-response")
				default:
					t.Error("remember choice selected another route")
				}
			}))
			t.Cleanup(server.Close)
			request := passwordLoginRequest(t, server)
			if test.present {
				request.Remember = &test.choice
			}
			response, err := identitytest.IdentitytestLogin(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("remember password dialog failed", err)
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != "original-response" || response.StatusCode != http.StatusAccepted || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || calls.Load() != 2 {
				t.Fatal("remember password dialog lost verified TLS or original response custody")
			}
		})
	}
}

func TestIdentitytestLoginKeepsOriginalBrowserDialogAndResponse(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" {
			t.Error("login changed the native request policy")
		}
		var body map[string]any
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("login did not send JSON")
		}
		switch r.URL.Path {
		case "/v1/session/preauth-issue":
			if len(body) != 1 || body["method"] != "password" {
				t.Error("login did not select only password preauth")
			}
			http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-flow-custody", Path: "/", Secure: true, HttpOnly: true})
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commandID":"`+loginFlow+`","commitOutcome":"committed"}`)
		case "/v1/password/signin":
			cookie, err := r.Cookie("__Host-identity_flow")
			if err != nil || cookie.Value != "synthetic-flow-custody" || len(body) != 4 || body["flowID"] != loginFlow || body["identifier"] != "private@example.invalid" || body["password"] != "synthetic-private-password" || body["callbackURL"] != "https://"+r.Host+"/confirm" {
				t.Error("login lost original flow, credentials or callback custody")
			}
			http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "synthetic-session-custody", Path: "/", Secure: true, HttpOnly: true})
			w.Header().Set("X-CSRF-Token", "synthetic-synchronizer")
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, "unaltered-denied-response")
		default:
			t.Error("login called a route outside the selected two-request dialog")
		}
	}))
	t.Cleanup(server.Close)
	request := passwordLoginRequest(t, server)
	request.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "127.0.0.1"
	originalTransport, originalJar := request.Client.Transport, request.Client.Jar
	response, err := identitytest.IdentitytestLogin(t, context.Background(), request)
	if err != nil || response == nil {
		t.Fatal("bounded login dialog failed", err)
	}
	defer response.Body.Close()
	deadline, bounded := response.Request.Context().Deadline()
	if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
		t.Fatal("original response lost the complete dialog deadline")
	}
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "unaltered-denied-response" || response.StatusCode != http.StatusUnauthorized || response.Request.URL.String() != server.URL+"/v1/password/signin" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("X-CSRF-Token") != "synthetic-synchronizer" {
		t.Fatal("login consumed, reconstructed or reclassified the original response")
	}
	if calls.Load() != 2 || request.Client.Transport != originalTransport || request.Client.Jar != originalJar || request.Client.CheckRedirect != nil || request.Client.Timeout != 0 || request.Client.Transport.(*http.Transport).TLSClientConfig.ServerName != "127.0.0.1" {
		t.Fatal("login retried or mutated caller client configuration")
	}
	u, _ := url.Parse(server.URL)
	if len(originalJar.Cookies(u)) != 2 {
		t.Fatal("login did not use the caller's original browser jar")
	}
}

func TestIdentitytestLoginRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.PasswordLoginRequest)
	}{
		{"missing client", func(r *identitytest.PasswordLoginRequest) { r.Client = nil }},
		{"missing jar", func(r *identitytest.PasswordLoginRequest) { r.Client.Jar = nil }},
		{"default transport", func(r *identitytest.PasswordLoginRequest) { r.Client.Transport = nil }},
		{"arbitrary transport", func(r *identitytest.PasswordLoginRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.PasswordLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"absent trust", func(r *identitytest.PasswordLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.RootCAs = nil
		}},
		{"alternate TLS identity", func(r *identitytest.PasswordLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
		}},
		{"proxy", func(r *identitytest.PasswordLoginRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"dial override", func(r *identitytest.PasswordLoginRequest) {
			r.Client.Transport.(*http.Transport).DialContext = (&net.Dialer{}).DialContext
		}},
		{"TLS dial override", func(r *identitytest.PasswordLoginRequest) {
			r.Client.Transport.(*http.Transport).DialTLSContext = (&net.Dialer{}).DialContext
		}},
		{"TLS override", func(r *identitytest.PasswordLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{"custom": func(string, *tls.Conn) http.RoundTripper { return loginUnsafeTransport{} }}
		}},
		{"HTTP", func(r *identitytest.PasswordLoginRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"remote origin", func(r *identitytest.PasswordLoginRequest) { r.Origin = "https://example.invalid:8443" }},
		{"localhost", func(r *identitytest.PasswordLoginRequest) { r.Origin = "https://localhost:8443" }},
		{"origin path", func(r *identitytest.PasswordLoginRequest) { r.Origin += "/" }},
		{"origin query", func(r *identitytest.PasswordLoginRequest) { r.Origin += "?" }},
		{"origin credentials", func(r *identitytest.PasswordLoginRequest) { r.Origin = "https://private@127.0.0.1:8443" }},
		{"no identifier", func(r *identitytest.PasswordLoginRequest) { r.Identifier = "" }},
		{"oversized identifier", func(r *identitytest.PasswordLoginRequest) { r.Identifier = strings.Repeat("x", 1025) }},
		{"no password", func(r *identitytest.PasswordLoginRequest) { r.Password = "" }},
		{"oversized password", func(r *identitytest.PasswordLoginRequest) { r.Password = strings.Repeat("x", 16385) }},
		{"expanded JSON", func(r *identitytest.PasswordLoginRequest) { r.Password = strings.Repeat("\x00", 3000) }},
		{"remember exceeds body limit", func(r *identitytest.PasswordLoginRequest) {
			withoutPassword := `{"flowID":"` + loginFlow + `","identifier":"` + r.Identifier + `","password":"","callbackURL":"` + r.CallbackURL + `"}`
			r.Password = strings.Repeat("x", 16384-len(withoutPassword))
			r.Remember = new(bool)
		}},
		{"foreign callback", func(r *identitytest.PasswordLoginRequest) { r.CallbackURL = "https://127.0.0.1:1/confirm" }},
		{"callback query", func(r *identitytest.PasswordLoginRequest) { r.CallbackURL += "?private=credential" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := passwordLoginRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestLogin(t, context.Background(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("unsafe request was not rejected as invalid input")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid request reached the network")
	}
}

func TestIdentitytestLoginPreauthFailureNeverSubmitsPassword(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{"denied", `{"error":"synthetic-private-error"}`, http.StatusForbidden},
		{"not issued", `{"issued":false,"flowID":"` + loginFlow + `","commitOutcome":"committed"}`, http.StatusOK},
		{"not committed", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"unknown"}`, http.StatusOK},
		{"bad flow", `{"issued":true,"flowID":"synthetic-private-flow!","commitOutcome":"committed"}`, http.StatusOK},
		{"error present", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"committed","error":"synthetic-private-error"}`, http.StatusOK},
		{"trailing JSON", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"committed"} {}`, http.StatusOK},
		{"oversized", strings.Repeat("x", 16385), http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/session/preauth-issue" {
					t.Error("password was sent after failed preauth")
				}
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			response, err := identitytest.IdentitytestLogin(t, context.Background(), passwordLoginRequest(t, server))
			if err == nil || response != nil || strings.Contains(err.Error(), "synthetic-private") || calls.Load() != 1 {
				t.Fatal("failed preauth escaped safe bounded failure")
			}
		})
	}
}

func TestIdentitytestLoginNeverFollowsRedirects(t *testing.T) {
	for _, redirectAt := range []string{"/v1/session/preauth-issue", "/v1/password/signin"} {
		t.Run(redirectAt, func(t *testing.T) {
			var foreignCalls atomic.Int32
			foreign := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { foreignCalls.Add(1) }))
			t.Cleanup(foreign.Close)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == redirectAt {
					http.Redirect(w, r, foreign.URL+"/private", http.StatusTemporaryRedirect)
					return
				}
				io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
			}))
			t.Cleanup(server.Close)
			request := passwordLoginRequest(t, server)
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestLogin(t, context.Background(), request)
			if redirectAt == "/v1/session/preauth-issue" {
				if err == nil || response != nil || calls.Load() != 1 {
					t.Fatal("preauth redirect did not stop login")
				}
			} else {
				if err != nil || response == nil || response.StatusCode != http.StatusTemporaryRedirect || calls.Load() != 2 {
					t.Fatal("signin redirect was not returned untouched")
				}
				response.Body.Close()
			}
			if foreignCalls.Load() != 0 {
				t.Fatal("password dialog followed a redirect")
			}
		})
	}
}

func TestIdentitytestLoginCancellationAndTestCleanup(t *testing.T) {
	t.Run("requires test owner and context", func(t *testing.T) {
		var absent *testing.T
		for _, owner := range []testing.TB{nil, absent} {
			response, err := identitytest.IdentitytestLogin(owner, context.Background(), identitytest.PasswordLoginRequest{})
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("missing test owner was accepted")
			}
		}
		response, err := identitytest.IdentitytestLogin(t, nil, identitytest.PasswordLoginRequest{})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("missing cancellation owner was accepted")
		}
	})
	t.Run("already cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		response, err := identitytest.IdentitytestLogin(t, ctx, identitytest.PasswordLoginRequest{})
		if response != nil || !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation was not retained")
		}
	})
	t.Run("during preauth", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			<-r.Context().Done()
		}))
		t.Cleanup(server.Close)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		response, err := identitytest.IdentitytestLogin(t, ctx, passwordLoginRequest(t, server))
		if response != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal("in-flight cancellation lost its bounded cause")
		}
	})
	var response *http.Response
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/v1/session/preauth-issue" {
			io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
			return
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("body lifetime", func(t *testing.T) {
		var err error
		response, err = identitytest.IdentitytestLogin(t, context.Background(), passwordLoginRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("response context ended before the caller could read it")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel the original response")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the credential-bearing response")
	}
}

func TestPasswordLoginRequestRedactsCredentialFormattingAndSerialization(t *testing.T) {
	request := identitytest.PasswordLoginRequest{Origin: "https://private.invalid:8443", Identifier: "private@example.invalid", Password: "synthetic-private-password", CallbackURL: "https://private.invalid/confirm"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("request formatting disclosed credentials or fixture bindings")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("request allowed implicit credential serialization")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("request allowed implicit text credential serialization")
	}
}

func passwordLoginRequest(t testing.TB, server *httptest.Server) identitytest.PasswordLoginRequest {
	t.Helper()
	client := *server.Client()
	client.Transport = &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal("test browser jar could not be created")
	}
	client.Jar = jar
	return identitytest.PasswordLoginRequest{Client: &client, Origin: server.URL, Identifier: "private@example.invalid", Password: "synthetic-private-password", CallbackURL: server.URL + "/confirm"}
}

type loginUnsafeTransport struct{}

func (loginUnsafeTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("invalid caller transport must not be used")
}
