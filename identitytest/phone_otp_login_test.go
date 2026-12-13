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

const phoneOTPLoginCommand = "AAAAAAAAAAAAAAAAAAAAAg"

func TestIdentitytestPhoneOTPLoginPreservesOriginalDialog(t *testing.T) {
	for _, remember := range []bool{false, true} {
		name := "browser"
		if remember {
			name = "persistent"
		}
		t.Run(name, func(t *testing.T) {
			var calls, captures atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" {
					t.Error("phone OTP changed its native HTTP request policy")
				}
				body, err := io.ReadAll(io.LimitReader(r.Body, 16385))
				if err != nil {
					t.Error("cannot read bounded synthetic phone OTP request")
					return
				}
				defer clear(body)
				switch r.URL.Path {
				case "/v1/session/preauth-issue":
					want := fmt.Sprintf(`{"method":"phone-otp","identifier":"+12025550123","remember":%t}`, remember)
					if string(body) != want || r.Header.Get("Idempotency-Key") != "" {
						t.Error("phone OTP preauth lost exact original number or explicit remember choice")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-phone-flow", Path: "/", Secure: true, HttpOnly: true})
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
				case "/v1/phone/send-signin":
					cookie, cookieErr := r.Cookie("__Host-identity_flow")
					if string(body) != `{"flowID":"`+loginFlow+`","number":"+12025550123"}` || r.Header.Get("Idempotency-Key") != "original-phone-send-key" || cookieErr != nil || cookie.Value != "synthetic-phone-flow" || captures.Load() != 0 {
						t.Error("phone OTP Send lost original flow, browser or caller key custody")
					}
					w.WriteHeader(http.StatusAccepted)
					io.WriteString(w, `{"accepted":true,"commandID":"`+phoneOTPLoginCommand+`","commitOutcome":"committed"}`)
				case "/v1/phone/signin":
					cookie, cookieErr := r.Cookie("__Host-identity_flow")
					if string(body) != `{"flowID":"`+loginFlow+`","sendCommandID":"`+phoneOTPLoginCommand+`","code":"001234"}` || r.Header.Get("Idempotency-Key") != "" || cookieErr != nil || cookie.Value != "synthetic-phone-flow" || captures.Load() != 1 {
						t.Error("phone OTP signin lost original flow, committed Send or captured code custody")
					}
					cookie = &http.Cookie{Name: "__Host-session", Value: "synthetic-phone-session", Path: "/", Secure: true, HttpOnly: true}
					if remember {
						cookie.MaxAge, cookie.Expires = 120, time.Now().Add(2*time.Minute).UTC()
					}
					http.SetCookie(w, cookie)
					w.Header().Set("X-CSRF-Token", "synthetic-phone-csrf")
					w.WriteHeader(http.StatusAccepted)
					io.WriteString(w, "original-phone-OTP-response")
				default:
					t.Error("phone OTP selected another endpoint")
				}
			}))
			t.Cleanup(server.Close)
			request := phoneOTPLoginRequest(t, server)
			request.Remember = remember
			var captured []byte
			request.Capture = func(ctx context.Context, command identity.CommandID) ([]byte, error) {
				captures.Add(1)
				deadline, bounded := ctx.Deadline()
				if string(command) != phoneOTPLoginCommand || calls.Load() != 2 || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
					t.Error("capture did not receive exactly the committed original command and bounded context")
				}
				captured = []byte("001234")
				return captured, nil
			}
			transport, jar := request.Client.Transport, request.Client.Jar
			response, err := identitytest.IdentitytestPhoneOTPLogin(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("phone OTP dialog did not return its original response")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
				t.Fatal("phone OTP final response lost the complete-dialog deadline")
			}
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != "original-phone-OTP-response" || response.StatusCode != http.StatusAccepted || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.String() != server.URL+"/v1/phone/signin" || response.Header.Get("X-CSRF-Token") != "synthetic-phone-csrf" || len(response.Cookies()) != 1 || response.Cookies()[0].Value != "synthetic-phone-session" || (response.Cookies()[0].MaxAge > 0) != remember || response.Cookies()[0].Expires.IsZero() != !remember {
				t.Fatal("phone OTP consumed, reconstructed or reclassified the native response or expiry")
			}
			origin, _ := url.Parse(server.URL)
			if calls.Load() != 3 || captures.Load() != 1 || request.Client.Transport != transport || request.Client.Jar != jar || request.Client.Timeout != 0 || len(jar.Cookies(origin)) != 2 || strings.Trim(string(captured), "\x00") != "" {
				t.Fatal("phone OTP retried, changed caller browser custody or retained transferred capture bytes")
			}
		})
	}
}

func TestIdentitytestPhoneOTPLoginStopsBeforeCaptureOnEarlyFailure(t *testing.T) {
	for _, test := range []struct {
		name, stage, body string
		status            int
		cookie, csrf      bool
	}{
		{"preauth denied", "preauth", `{"error":"synthetic-private"}`, 403, false, false},
		{"preauth redirect", "preauth", "", 307, false, false},
		{"preauth not issued", "preauth", `{"issued":false,"flowID":"` + loginFlow + `","commitOutcome":"committed"}`, 200, false, false},
		{"preauth unknown", "preauth", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"unknown"}`, 200, false, false},
		{"preauth invalid flow", "preauth", `{"issued":true,"flowID":"synthetic-private","commitOutcome":"committed"}`, 200, false, false},
		{"preauth trailing JSON", "preauth", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"committed"} {}`, 200, false, false},
		{"preauth oversized", "preauth", strings.Repeat("x", 16385), 200, false, false},
		{"send denied", "send", `{"error":"synthetic-private"}`, 503, false, false},
		{"send redirect", "send", "", 307, false, false},
		{"send not accepted", "send", `{"accepted":false,"commandID":"` + phoneOTPLoginCommand + `","commitOutcome":"committed"}`, 202, false, false},
		{"send unknown", "send", `{"accepted":true,"commandID":"` + phoneOTPLoginCommand + `","commitOutcome":"unknown"}`, 202, false, false},
		{"send invalid command", "send", `{"accepted":true,"commandID":"synthetic-private","commitOutcome":"committed"}`, 202, false, false},
		{"send native error", "send", `{"accepted":true,"commandID":"` + phoneOTPLoginCommand + `","commitOutcome":"committed","error":"synthetic-private"}`, 202, false, false},
		{"send trailing JSON", "send", `{"accepted":true,"commandID":"` + phoneOTPLoginCommand + `","commitOutcome":"committed"} {}`, 202, false, false},
		{"send oversized", "send", strings.Repeat("x", 16385), 202, false, false},
		{"send cookie", "send", `{"accepted":true,"commandID":"` + phoneOTPLoginCommand + `","commitOutcome":"committed"}`, 202, true, false},
		{"send CSRF", "send", `{"accepted":true,"commandID":"` + phoneOTPLoginCommand + `","commitOutcome":"committed"}`, 202, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls, captures atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/v1/session/preauth-issue" && test.stage == "send" {
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
					return
				}
				if r.URL.Path != "/v1/session/preauth-issue" && (test.stage != "send" || r.URL.Path != "/v1/phone/send-signin") {
					t.Error("early failure selected a successor request")
				}
				if test.cookie {
					http.SetCookie(w, &http.Cookie{Name: "__Host-unexpected", Value: "synthetic-private", Path: "/", Secure: true})
				}
				if test.csrf {
					w.Header().Set("X-CSRF-Token", "synthetic-private")
				}
				w.Header().Set("Location", "https://"+r.Host+"/must-not-follow")
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			request := phoneOTPLoginRequest(t, server)
			request.Capture = func(context.Context, identity.CommandID) ([]byte, error) {
				captures.Add(1)
				return []byte("001234"), nil
			}
			response, err := identitytest.IdentitytestPhoneOTPLogin(t, t.Context(), request)
			wantCalls := int32(1)
			if test.stage == "send" {
				wantCalls = 2
			}
			if err == nil || response != nil || captures.Load() != 0 || calls.Load() != wantCalls || strings.Contains(err.Error(), "private") {
				t.Fatal("early phone OTP failure did not stop safely before capture and successor work")
			}
		})
	}
}

func TestIdentitytestPhoneOTPLoginCaptureFailureStopsWithoutRetry(t *testing.T) {
	for _, name := range []string{"callback error", "cancelled callback", "empty", "short", "oversized", "invalid UTF8", "control"} {
		t.Run(name, func(t *testing.T) {
			var calls, captures atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/v1/session/preauth-issue" {
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
					return
				}
				if r.URL.Path != "/v1/phone/send-signin" {
					t.Error("capture failure submitted a successor request")
				}
				w.WriteHeader(202)
				io.WriteString(w, `{"accepted":true,"commandID":"`+phoneOTPLoginCommand+`","commitOutcome":"committed"}`)
			}))
			t.Cleanup(server.Close)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			request := phoneOTPLoginRequest(t, server)
			var transferred []byte
			request.Capture = func(context.Context, identity.CommandID) ([]byte, error) {
				captures.Add(1)
				switch name {
				case "callback error":
					transferred = []byte("001234")
					return transferred, errors.New("synthetic-private capture details")
				case "cancelled callback":
					cancel()
					transferred = []byte("001234")
					return transferred, context.Canceled
				case "oversized":
					transferred = []byte(strings.Repeat("1", 16385))
				case "short":
					transferred = []byte("123")
				case "invalid UTF8":
					transferred = []byte{0xff}
				case "control":
					transferred = []byte("00123\n")
				}
				return transferred, nil
			}
			response, err := identitytest.IdentitytestPhoneOTPLogin(t, ctx, request)
			if err == nil || response != nil || calls.Load() != 2 || captures.Load() != 1 || strings.Contains(err.Error(), "private") || strings.Trim(string(transferred), "\x00") != "" {
				t.Fatal("capture failure retried, disclosed a code or retained transferred custody")
			}
			if name == "cancelled callback" && !errors.Is(err, context.Canceled) {
				t.Fatal("capture cancellation lost context identity")
			}
		})
	}
}

func TestIdentitytestPhoneOTPLoginReturnsOriginalDenialOrRedirectUnread(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTemporaryRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{}, 1)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch r.URL.Path {
				case "/v1/session/preauth-issue":
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
				case "/v1/phone/send-signin":
					w.WriteHeader(202)
					io.WriteString(w, `{"accepted":true,"commandID":"`+phoneOTPLoginCommand+`","commitOutcome":"committed"}`)
				case "/v1/phone/signin":
					w.Header().Set("Location", "https://"+r.Host+"/must-not-follow")
					w.WriteHeader(status)
					w.(http.Flusher).Flush()
					select {
					case <-release:
						io.WriteString(w, "original-native-denial")
					case <-r.Context().Done():
					}
				default:
					t.Error("phone OTP followed a redirect or attempted recovery")
				}
			}))
			t.Cleanup(server.Close)
			response, err := identitytest.IdentitytestPhoneOTPLogin(t, t.Context(), phoneOTPLoginRequest(t, server))
			if err != nil || response == nil {
				t.Fatal("phone OTP did not return unread native denial headers")
			}
			defer response.Body.Close()
			release <- struct{}{}
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != "original-native-denial" || response.StatusCode != status || response.Header.Get("Location") != server.URL+"/must-not-follow" || calls.Load() != 3 {
				t.Fatal("phone OTP consumed, retried or changed native denial custody")
			}
		})
	}
}

func TestIdentitytestPhoneOTPLoginRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.PhoneOTPLoginRequest)
	}{
		{"missing client", func(r *identitytest.PhoneOTPLoginRequest) { r.Client = nil }},
		{"missing jar", func(r *identitytest.PhoneOTPLoginRequest) { r.Client.Jar = nil }},
		{"unverified TLS", func(r *identitytest.PhoneOTPLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP", func(r *identitytest.PhoneOTPLoginRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"no number", func(r *identitytest.PhoneOTPLoginRequest) { r.Number = "" }},
		{"oversized number", func(r *identitytest.PhoneOTPLoginRequest) { r.Number = strings.Repeat("1", 1025) }},
		{"no capture", func(r *identitytest.PhoneOTPLoginRequest) { r.Capture = nil }},
		{"no key", func(r *identitytest.PhoneOTPLoginRequest) { r.SendKey = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := phoneOTPLoginRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestPhoneOTPLogin(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
				t.Fatal("invalid phone OTP request was not rejected before network IO")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestPhoneOTPLogin(t, ctx, phoneOTPLoginRequest(t, server)); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("phone OTP ignored caller cancellation")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid phone OTP input reached the network")
	}
}

func TestIdentitytestPhoneOTPLoginRequestRedactsCustody(t *testing.T) {
	request := identitytest.PhoneOTPLoginRequest{Number: "synthetic-private-number", SendKey: "synthetic-private-key"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if strings.Contains(fmt.Sprintf(verb, request), "private") {
			t.Fatal("phone OTP request formatting disclosed fixture custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("phone OTP request JSON exported fixture custody")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("phone OTP request text exported fixture custody")
	}
}

func phoneOTPLoginRequest(t *testing.T, server *httptest.Server) identitytest.PhoneOTPLoginRequest {
	t.Helper()
	password := passwordLoginRequest(t, server)
	return identitytest.PhoneOTPLoginRequest{Client: password.Client, Origin: password.Origin, Number: "+12025550123", SendKey: "original-phone-send-key", Capture: func(context.Context, identity.CommandID) ([]byte, error) { return []byte("001234"), nil }}
}
