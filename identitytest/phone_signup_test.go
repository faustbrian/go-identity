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

const phoneSignupCommand = "AAAAAAAAAAAAAAAAAAAAAg"

func TestIdentitytestPhoneSignupPreservesOriginalDialog(t *testing.T) {
	for _, remember := range []bool{false, true} {
		t.Run(fmt.Sprintf("remember=%t", remember), func(t *testing.T) {
			var calls, captures atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != "" {
					t.Error("phone signup changed the native HTTP request profile")
				}
				wire, err := io.ReadAll(io.LimitReader(r.Body, 16385))
				if err != nil {
					t.Error("cannot read bounded synthetic signup request")
					return
				}
				defer clear(wire)
				switch r.URL.Path {
				case "/v1/session/preauth-issue":
					want := fmt.Sprintf(`{"method":"phone-signup","identifier":"+12025550123","remember":%t}`, remember)
					if string(wire) != want || r.Header.Get("Idempotency-Key") != "" {
						t.Error("signup preauth changed the original target or explicit remember choice")
					}
					phoneSignupPreauth(t, w)
				case "/v1/phone/send-verification":
					phoneSignupAssertBrowser(t, r)
					if string(wire) != `{"flowID":"`+loginFlow+`","number":"+12025550123"}` || r.Header.Get("Idempotency-Key") != "original-phone-signup-send" || captures.Load() != 0 {
						t.Error("signup Send changed original preauth, number or caller key custody")
					}
					phoneSignupSend(w)
				case "/v1/phone/verify":
					phoneSignupAssertBrowser(t, r)
					if string(wire) != `{"flowID":"`+loginFlow+`","sendCommandID":"`+phoneSignupCommand+`","code":"001234"}` || r.Header.Get("Idempotency-Key") != "" || captures.Load() != 1 {
						t.Error("signup Verify changed original Send/code or supplied another native attempt key")
					}
					cookie := &http.Cookie{Name: "__Host-session", Value: "synthetic-signup-session", Path: "/", Secure: true, HttpOnly: true}
					if remember {
						cookie.MaxAge, cookie.Expires = 120, time.Now().Add(2*time.Minute).UTC()
					}
					http.SetCookie(w, cookie)
					w.Header().Set("X-CSRF-Token", "synthetic-signup-csrf")
					io.WriteString(w, "original-native-signup-response")
				default:
					t.Error("signup selected an unrelated endpoint")
				}
			}))
			t.Cleanup(server.Close)
			request := phoneSignupRequest(t, server)
			request.Remember = remember
			var transferred []byte
			request.Capture = func(ctx context.Context, command identity.CommandID) ([]byte, error) {
				captures.Add(1)
				deadline, bounded := ctx.Deadline()
				if string(command) != phoneSignupCommand || calls.Load() != 2 || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
					t.Error("signup capture lost the exact committed Send or bounded context")
				}
				transferred = []byte("001234")
				return transferred, nil
			}
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			response, err := identitytest.IdentitytestPhoneSignup(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("original signup dialog did not return its native response")
			}
			defer response.Body.Close()
			wire, err := io.ReadAll(response.Body)
			cookies := response.Cookies()
			deadline, bounded := response.Request.Context().Deadline()
			if err != nil || string(wire) != "original-native-signup-response" || response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Request.URL.String() != server.URL+"/v1/phone/verify" || !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || response.Header.Get("X-CSRF-Token") != "synthetic-signup-csrf" || len(cookies) != 1 || cookies[0].Value != "synthetic-signup-session" || (cookies[0].MaxAge > 0) != remember || cookies[0].Expires.IsZero() != !remember {
				t.Fatal("signup changed its native final response, TLS, deadline or cookie expiry")
			}
			origin, _ := url.Parse(server.URL)
			if calls.Load() != 3 || captures.Load() != 1 || request.Client.Transport != originalTransport || request.Client.Jar != originalJar || request.Client.Timeout != 0 || request.Client.CheckRedirect != nil || len(originalJar.Cookies(origin)) != 3 || strings.Trim(string(transferred), "\x00") != "" {
				t.Fatal("signup retried, replaced browser custody or retained transferred SMS bytes")
			}
		})
	}
}

func TestIdentitytestPhoneSignupStopsBeforeCaptureOnEarlyFailure(t *testing.T) {
	for _, test := range []struct {
		name, stage, body string
		status            int
		cookie, csrf      bool
	}{
		{"preauth denied", "preauth", `{"error":"synthetic-private"}`, 403, false, false},
		{"preauth redirect", "preauth", "", 307, false, false},
		{"preauth unknown", "preauth", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"unknown"}`, 200, false, false},
		{"preauth invalid flow", "preauth", `{"issued":true,"flowID":"synthetic-private","commitOutcome":"committed"}`, 200, false, false},
		{"preauth trailing JSON", "preauth", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"committed"} {}`, 200, false, false},
		{"preauth oversized", "preauth", strings.Repeat("x", 16385), 200, false, false},
		{"send denied", "send", `{"error":"synthetic-private"}`, 503, false, false},
		{"send redirect", "send", "", 307, false, false},
		{"send not accepted", "send", `{"accepted":false,"commandID":"` + phoneSignupCommand + `","commitOutcome":"committed"}`, 202, false, false},
		{"send unknown", "send", `{"accepted":true,"commandID":"` + phoneSignupCommand + `","commitOutcome":"unknown"}`, 202, false, false},
		{"send invalid command", "send", `{"accepted":true,"commandID":"synthetic-private","commitOutcome":"committed"}`, 202, false, false},
		{"send native error", "send", `{"accepted":true,"commandID":"` + phoneSignupCommand + `","commitOutcome":"committed","error":"synthetic-private"}`, 202, false, false},
		{"send oversized", "send", strings.Repeat("x", 16385), 202, false, false},
		{"send cookie", "send", `{"accepted":true,"commandID":"` + phoneSignupCommand + `","commitOutcome":"committed"}`, 202, true, false},
		{"send CSRF", "send", `{"accepted":true,"commandID":"` + phoneSignupCommand + `","commitOutcome":"committed"}`, 202, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls, captures atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/v1/session/preauth-issue" && test.stage == "send" {
					phoneSignupPreauth(t, w)
					return
				}
				if r.URL.Path != "/v1/session/preauth-issue" && (test.stage != "send" || r.URL.Path != "/v1/phone/send-verification") {
					t.Error("early signup failure selected a successor request")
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
			request := phoneSignupRequest(t, server)
			request.Capture = func(context.Context, identity.CommandID) ([]byte, error) {
				captures.Add(1)
				return []byte("001234"), nil
			}
			response, err := identitytest.IdentitytestPhoneSignup(t, t.Context(), request)
			wantCalls := int32(1)
			if test.stage == "send" {
				wantCalls = 2
			}
			if err == nil || response != nil || calls.Load() != wantCalls || captures.Load() != 0 || strings.Contains(err.Error(), "private") {
				t.Fatal("early signup failure did not stop safely before capture and Verify")
			}
		})
	}
}

func TestIdentitytestPhoneSignupCaptureFailureStopsWithoutRetry(t *testing.T) {
	for _, scenario := range []string{"callback error", "cancelled", "empty", "short", "oversized", "control", "invalid UTF8"} {
		t.Run(scenario, func(t *testing.T) {
			var calls, captures atomic.Int32
			server := phoneSignupReadyServer(t, &calls, nil)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			request := phoneSignupRequest(t, server)
			var transferred []byte
			request.Capture = func(context.Context, identity.CommandID) ([]byte, error) {
				captures.Add(1)
				switch scenario {
				case "callback error":
					transferred = []byte("001234")
					return transferred, errors.New("synthetic-private capture details")
				case "cancelled":
					cancel()
					transferred = []byte("001234")
					return transferred, context.Canceled
				case "short":
					transferred = []byte("123")
				case "oversized":
					transferred = []byte(strings.Repeat("1", 129))
				case "control":
					transferred = []byte("00123\n")
				case "invalid UTF8":
					transferred = []byte{0xff}
				}
				return transferred, nil
			}
			response, err := identitytest.IdentitytestPhoneSignup(t, ctx, request)
			if err == nil || response != nil || calls.Load() != 2 || captures.Load() != 1 || strings.Contains(err.Error(), "private") || strings.Trim(string(transferred), "\x00") != "" {
				t.Fatal("capture failure submitted Verify, retried or retained/disclosed transferred code custody")
			}
			if scenario == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatal("capture cancellation lost the caller's context error")
			}
		})
	}
}

func TestIdentitytestPhoneSignupReturnsFinalResponseUnread(t *testing.T) {
	for _, status := range []int{200, 403, 503, 307} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{}, 1)
			server := phoneSignupReadyServer(t, &calls, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "https://"+r.Host+"/must-not-follow")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					io.WriteString(w, "original-unread-signup-response")
				case <-r.Context().Done():
				}
			})
			response, err := identitytest.IdentitytestPhoneSignup(t, t.Context(), phoneSignupRequest(t, server))
			if err != nil || response == nil {
				t.Fatal("signup consumed or reclassified the native final response before returning headers")
			}
			defer response.Body.Close()
			release <- struct{}{}
			wire, err := io.ReadAll(response.Body)
			if err != nil || string(wire) != "original-unread-signup-response" || response.StatusCode != status || response.Header.Get("Location") != server.URL+"/must-not-follow" || calls.Load() != 3 {
				t.Fatal("signup changed, retried or followed the final native response")
			}
		})
	}
}

func TestIdentitytestPhoneSignupRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.PhoneSignupRequest)
	}{
		{"missing client", func(r *identitytest.PhoneSignupRequest) { r.Client = nil }},
		{"missing jar", func(r *identitytest.PhoneSignupRequest) { r.Client.Jar = nil }},
		{"unverified TLS", func(r *identitytest.PhoneSignupRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP", func(r *identitytest.PhoneSignupRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"no number", func(r *identitytest.PhoneSignupRequest) { r.Number = "" }},
		{"oversized number", func(r *identitytest.PhoneSignupRequest) { r.Number = strings.Repeat("1", 65) }},
		{"invalid number UTF8", func(r *identitytest.PhoneSignupRequest) { r.Number = string([]byte{0xff}) }},
		{"no capture", func(r *identitytest.PhoneSignupRequest) { r.Capture = nil }},
		{"no key", func(r *identitytest.PhoneSignupRequest) { r.SendKey = "" }},
		{"non-token key", func(r *identitytest.PhoneSignupRequest) { r.SendKey = "not a token" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := phoneSignupRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestPhoneSignup(t, t.Context(), request)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil {
				t.Fatal("invalid signup input was not rejected before any network request")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := identitytest.IdentitytestPhoneSignup(t, ctx, phoneSignupRequest(t, server)); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("signup ignored existing caller cancellation")
	}
	if response, err := identitytest.IdentitytestPhoneSignup(nil, t.Context(), phoneSignupRequest(t, server)); response != nil || err == nil {
		t.Fatal("signup accepted missing test ownership")
	}
	if response, err := identitytest.IdentitytestPhoneSignup(t, nil, phoneSignupRequest(t, server)); response != nil || err == nil {
		t.Fatal("signup accepted missing context custody")
	}
	if calls.Load() != 0 {
		t.Fatal("invalid signup input reached the network")
	}
}

func TestIdentitytestPhoneSignupPreservesDeadlineAndCleanup(t *testing.T) {
	var calls atomic.Int32
	closed := make(chan struct{})
	server := phoneSignupReadyServer(t, &calls, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(closed)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	t.Run("owned dialog", func(t *testing.T) {
		response, err := identitytest.IdentitytestPhoneSignup(t, ctx, phoneSignupRequest(t, server))
		if err != nil || response == nil {
			t.Fatal("signup did not return its outstanding native response")
		}
		actual, bounded := response.Request.Context().Deadline()
		if !bounded || !actual.Equal(deadline) {
			t.Fatal("signup extended the earlier caller deadline")
		}
	})
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("test cleanup did not close the outstanding signup response")
	}
}

func TestIdentitytestPhoneSignupPreservesNativeCodeEnvelope(t *testing.T) {
	for _, code := range []string{"0Ab!", strings.Repeat("A", 128)} {
		t.Run(fmt.Sprintf("bytes=%d", len(code)), func(t *testing.T) {
			var calls atomic.Int32
			server := phoneSignupReadyServer(t, &calls, func(w http.ResponseWriter, r *http.Request) {
				var submitted struct {
					FlowID, SendCommandID, Code string
				}
				if json.NewDecoder(r.Body).Decode(&submitted) != nil || submitted.FlowID != loginFlow || submitted.SendCommandID != phoneSignupCommand || submitted.Code != code {
					t.Error("signup normalized or restricted the native visible-ASCII code envelope")
				}
				w.WriteHeader(http.StatusForbidden)
			})
			request := phoneSignupRequest(t, server)
			request.Capture = func(context.Context, identity.CommandID) ([]byte, error) { return []byte(code), nil }
			response, err := identitytest.IdentitytestPhoneSignup(t, t.Context(), request)
			if err != nil || response == nil {
				t.Fatal("signup rejected a structurally valid original native code")
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusForbidden || calls.Load() != 3 {
				t.Fatal("signup did not preserve the native result for an accepted code shape")
			}
		})
	}
}

func TestIdentitytestPhoneSignupDoesNotReplayUncertainSubmission(t *testing.T) {
	for _, stage := range []string{"send", "verify"} {
		t.Run(stage, func(t *testing.T) {
			var calls, captures atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/v1/session/preauth-issue" {
					phoneSignupPreauth(t, w)
					return
				}
				if r.URL.Path == "/v1/phone/send-verification" && stage == "verify" {
					phoneSignupSend(w)
					return
				}
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Error("cannot consume uncertain synthetic submission")
				}
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("cannot close uncertain synthetic response")
					return
				}
				_ = connection.Close()
			}))
			t.Cleanup(server.Close)
			request := phoneSignupRequest(t, server)
			request.Capture = func(context.Context, identity.CommandID) ([]byte, error) {
				captures.Add(1)
				return []byte("001234"), nil
			}
			response, err := identitytest.IdentitytestPhoneSignup(t, t.Context(), request)
			wantCalls, wantCaptures := int32(2), int32(0)
			if stage == "verify" {
				wantCalls, wantCaptures = 3, 1
			}
			if err == nil || response != nil || calls.Load() != wantCalls || captures.Load() != wantCaptures {
				t.Fatal("uncertain signup IO was replayed or selected successor work")
			}
		})
	}
}

func TestIdentitytestPhoneSignupRequestRedactsCustody(t *testing.T) {
	request := identitytest.PhoneSignupRequest{Number: "synthetic-private-number", SendKey: "synthetic-private-key"}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if strings.Contains(fmt.Sprintf(verb, request), "private") {
			t.Fatal("signup formatting disclosed private fixture custody")
		}
	}
	if wire, err := json.Marshal(request); err == nil || len(wire) != 0 {
		t.Fatal("signup request permitted implicit JSON export")
	}
	if wire, err := request.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("signup request permitted implicit text export")
	}
}

func phoneSignupRequest(t testing.TB, server *httptest.Server) identitytest.PhoneSignupRequest {
	t.Helper()
	base := passwordLoginRequest(t, server)
	return identitytest.PhoneSignupRequest{Client: base.Client, Origin: base.Origin, Number: "+12025550123", SendKey: "original-phone-signup-send", Capture: func(context.Context, identity.CommandID) ([]byte, error) { return []byte("001234"), nil }}
}

func phoneSignupPreauth(t testing.TB, w http.ResponseWriter) {
	t.Helper()
	for name, value := range map[string]string{"__Host-identity_flow": "synthetic-signup-flow", "__Host-identity_device": "synthetic-signup-device"} {
		http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true})
	}
	io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
}

func phoneSignupSend(w http.ResponseWriter) {
	w.WriteHeader(http.StatusAccepted)
	io.WriteString(w, `{"accepted":true,"commandID":"`+phoneSignupCommand+`","commitOutcome":"committed"}`)
}

func phoneSignupAssertBrowser(t testing.TB, r *http.Request) {
	t.Helper()
	for name, value := range map[string]string{"__Host-identity_flow": "synthetic-signup-flow", "__Host-identity_device": "synthetic-signup-device"} {
		cookie, err := r.Cookie(name)
		if err != nil || cookie.Value != value {
			t.Error("signup lost an original server-issued browser cookie")
		}
	}
}

func phoneSignupReadyServer(t testing.TB, calls *atomic.Int32, final http.HandlerFunc) *httptest.Server {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		switch r.URL.Path {
		case "/v1/session/preauth-issue":
			phoneSignupPreauth(t, w)
		case "/v1/phone/send-verification":
			phoneSignupSend(w)
		case "/v1/phone/verify":
			if final == nil {
				t.Error("signup selected Verify after a failed capture")
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			final.ServeHTTP(w, r)
		default:
			t.Error("signup selected an unrelated endpoint")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}
