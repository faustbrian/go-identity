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

func TestIdentitytestPhonePasswordLoginPreservesNativeDialog(t *testing.T) {
	for _, choice := range []struct {
		name     string
		phone    string
		remember *bool
		member   string
	}{
		{name: "default", phone: "+12025550123"},
		{name: "browser", phone: "+12025550123", remember: new(false), member: `,"remember":false`},
		{name: "persistent", phone: "+12025550123", remember: new(true), member: `,"remember":true`},
		{name: "unmodified national input", phone: "2025550123"},
	} {
		t.Run(choice.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" {
					t.Error("phone password dialog changed its native request policy")
				}
				body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
				if err != nil {
					t.Error("phone password request could not be read")
					return
				}
				switch r.URL.Path {
				case "/v1/session/preauth-issue":
					if string(body) != `{"method":"phone-password","identifier":"`+choice.phone+`"`+choice.member+`}` {
						t.Error("phone preauth changed the original identifier or remember choice")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-phone-flow", Path: "/", Secure: true, HttpOnly: true})
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
				case "/v1/phone/password-signin":
					want := `{"flowID":"` + loginFlow + `","phoneNumber":"` + choice.phone + `","password":"synthetic-private-password","callbackURL":"https://` + r.Host + `/confirm"` + choice.member + `}`
					cookie, cookieErr := r.Cookie("__Host-identity_flow")
					if string(body) != want || cookieErr != nil || cookie.Value != "synthetic-phone-flow" {
						t.Error("phone signin lost original target-bound flow, password or remember custody")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "synthetic-phone-session", Path: "/", Secure: true, HttpOnly: true})
					w.Header().Set("X-CSRF-Token", "synthetic-phone-csrf")
					w.WriteHeader(http.StatusAccepted)
					io.WriteString(w, "original-phone-response")
				default:
					t.Error("phone password dialog selected another endpoint")
				}
			}))
			t.Cleanup(server.Close)
			request := phonePasswordLoginRequest(t, server)
			request.PhoneNumber = choice.phone
			request.Remember = choice.remember
			transport, jar := request.Client.Transport, request.Client.Jar
			response, err := identitytest.IdentitytestPhonePasswordLogin(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("phone password dialog did not return its original response")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
				t.Fatal("phone response lost its complete-dialog bound")
			}
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != "original-phone-response" || response.StatusCode != http.StatusAccepted || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.String() != server.URL+"/v1/phone/password-signin" || response.Header.Get("X-CSRF-Token") != "synthetic-phone-csrf" || len(response.Cookies()) != 1 || response.Cookies()[0].Value != "synthetic-phone-session" {
				t.Fatal("phone password dialog consumed, reconstructed or reclassified native response custody")
			}
			origin, _ := url.Parse(server.URL)
			if calls.Load() != 2 || request.Client.Transport != transport || request.Client.Jar != jar || request.Client.Timeout != 0 || request.Client.CheckRedirect != nil || len(jar.Cookies(origin)) != 2 {
				t.Fatal("phone password dialog retried, replaced the jar or mutated the caller's client")
			}
		})
	}
}

func TestIdentitytestPhonePasswordLoginPreservesDenialsAndRedirects(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTemporaryRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/v1/session/preauth-issue" {
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
					return
				}
				if r.URL.Path != "/v1/phone/password-signin" {
					t.Error("phone password dialog followed a redirect or used authentication fallback")
				}
				w.Header().Set("Location", "https://"+r.Host+"/must-not-follow")
				w.WriteHeader(status)
				io.WriteString(w, "native-phone-denial")
			}))
			t.Cleanup(server.Close)
			request := phonePasswordLoginRequest(t, server)
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error {
				t.Error("caller redirect policy was invoked")
				return http.ErrUseLastResponse
			}
			response, err := identitytest.IdentitytestPhonePasswordLogin(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("phone native denial was reinterpreted as a driver error")
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || response.StatusCode != status || string(body) != "native-phone-denial" || response.Header.Get("Location") != server.URL+"/must-not-follow" || calls.Load() != 2 {
				t.Fatal("phone native denial or redirect was changed or retried")
			}
		})
	}
}

func TestIdentitytestPhonePasswordLoginPreauthFailureNeverSubmitsPassword(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{"denied", `{"error":"synthetic-private-error"}`, http.StatusForbidden},
		{"redirect", "", http.StatusTemporaryRedirect},
		{"uncommitted", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"unknown"}`, http.StatusOK},
		{"not issued", `{"issued":false,"flowID":"` + loginFlow + `","commitOutcome":"committed"}`, http.StatusOK},
		{"invalid flow", `{"issued":true,"flowID":"private-invalid","commitOutcome":"committed"}`, http.StatusOK},
		{"native error", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"committed","error":"synthetic-private-error"}`, http.StatusOK},
		{"trailing JSON", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"committed"} {}`, http.StatusOK},
		{"oversized", strings.Repeat("x", 16385), http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/session/preauth-issue" {
					t.Error("phone password was submitted after failed preauth")
				}
				w.Header().Set("Location", "https://"+r.Host+"/must-not-follow")
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			response, err := identitytest.IdentitytestPhonePasswordLogin(t, t.Context(), phonePasswordLoginRequest(t, server))
			if err == nil || response != nil || strings.Contains(err.Error(), "private") || calls.Load() != 1 {
				t.Fatal("failed phone preauth did not stop safely before password submission")
			}
		})
	}
}

func TestIdentitytestPhonePasswordLoginRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.PhonePasswordLoginRequest)
	}{
		{"missing client", func(r *identitytest.PhonePasswordLoginRequest) { r.Client = nil }},
		{"missing jar", func(r *identitytest.PhonePasswordLoginRequest) { r.Client.Jar = nil }},
		{"unverified TLS", func(r *identitytest.PhonePasswordLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP", func(r *identitytest.PhonePasswordLoginRequest) {
			r.Origin = strings.Replace(r.Origin, "https:", "http:", 1)
		}},
		{"no phone", func(r *identitytest.PhonePasswordLoginRequest) { r.PhoneNumber = "" }},
		{"oversized phone", func(r *identitytest.PhonePasswordLoginRequest) { r.PhoneNumber = strings.Repeat("x", 1025) }},
		{"no password", func(r *identitytest.PhonePasswordLoginRequest) { r.Password = "" }},
		{"expanded JSON", func(r *identitytest.PhonePasswordLoginRequest) { r.Password = strings.Repeat("\x00", 3000) }},
		{"phone wire exceeds email wire limit", func(r *identitytest.PhonePasswordLoginRequest) {
			emailBody := `{"flowID":"` + loginFlow + `","identifier":"` + r.PhoneNumber + `","password":"","callbackURL":"` + r.CallbackURL + `"}`
			r.Password = strings.Repeat("x", 16384-len(emailBody))
		}},
		{"foreign callback", func(r *identitytest.PhonePasswordLoginRequest) { r.CallbackURL = "https://127.0.0.1:1/confirm" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := phonePasswordLoginRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestPhonePasswordLogin(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
				t.Fatal("invalid phone login input was not rejected before network IO")
			}
		})
	}
	request := phonePasswordLoginRequest(t, server)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestPhonePasswordLogin(t, ctx, request); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("phone dialog ignored caller cancellation")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid phone dialog reached the network")
	}
}

func TestIdentitytestPhonePasswordLoginReturnsBeforeReadingFinalBody(t *testing.T) {
	var calls atomic.Int32
	releaseBody := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/v1/session/preauth-issue" {
			io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		w.(http.Flusher).Flush()
		select {
		case <-releaseBody:
			io.WriteString(w, "caller-released-original-body")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	// This closes before the listener during cleanup even if the driver tries
	// to consume the body and exhausts this deliberately shorter caller budget.
	t.Cleanup(func() { close(releaseBody) })
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	response, err := identitytest.IdentitytestPhonePasswordLogin(t, ctx, phonePasswordLoginRequest(t, server))
	if err != nil || response == nil || ctx.Err() != nil || calls.Load() != 2 {
		t.Fatal("phone driver waited for or consumed the final body before returning")
	}
	defer response.Body.Close()
	releaseBody <- struct{}{}
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "caller-released-original-body" {
		t.Fatal("caller did not receive the unread original phone response body")
	}
}

func TestPhonePasswordLoginRequestRedactsCredentials(t *testing.T) {
	request := identitytest.PhonePasswordLoginRequest{PhoneNumber: "private-phone", Password: "private-password", Origin: "private-origin"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprint(&request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("phone login formatting disclosed private inputs")
		}
	}
	if wire, err := json.Marshal(request); err == nil || strings.Contains(string(wire), "private") {
		t.Fatal("phone login allowed implicit JSON credential export")
	}
	if wire, err := request.MarshalText(); err == nil || strings.Contains(string(wire), "private") {
		t.Fatal("phone login allowed implicit text credential export")
	}
}

func phonePasswordLoginRequest(t testing.TB, server *httptest.Server) identitytest.PhonePasswordLoginRequest {
	t.Helper()
	base := passwordLoginRequest(t, server)
	return identitytest.PhonePasswordLoginRequest{Client: base.Client, Origin: base.Origin, PhoneNumber: "+12025550123", Password: base.Password, CallbackURL: base.CallbackURL}
}
