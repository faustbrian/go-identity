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

const emailOTPLoginCommand = "AAAAAAAAAAAAAAAAAAAAAg"

func TestIdentitytestEmailOTPLoginKeepsOriginalBrowserDialogAndResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusUnauthorized, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("final-status-%d", status), func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
					t.Error("OTP login changed the native request envelope")
				}
				var body map[string]any
				if json.NewDecoder(r.Body).Decode(&body) != nil {
					t.Error("OTP login did not send JSON")
				}
				switch r.URL.Path {
				case "/v1/session/preauth-issue":
					if len(body) != 0 || r.Header.Get("Idempotency-Key") != "" {
						t.Error("OTP preauth did not omit method and retry key")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-flow-custody", Path: "/", Secure: true, HttpOnly: true})
					http.SetCookie(w, &http.Cookie{Name: "__Host-device", Value: "synthetic-device-custody", Path: "/", Secure: true, HttpOnly: true})
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
				case "/v1/otp/send":
					assertEmailOTPLoginBrowser(t, r)
					if len(body) != 2 || body["flowID"] != loginFlow || body["email"] != "private@example.invalid" || len(r.Header.Values("Idempotency-Key")) != 1 || r.Header.Get("Idempotency-Key") != "stable-private-send-key" {
						t.Error("OTP Send changed the original flow, recipient or caller key")
					}
					writeVerificationMail(t, directory, "new-code.json", "private@example.invalid", "001234", time.Now().Add(time.Minute))
					w.WriteHeader(http.StatusAccepted)
					io.WriteString(w, `{"accepted":true,"commandID":"`+emailOTPLoginCommand+`","commitOutcome":"committed"}`)
				case "/v1/otp/signin":
					assertEmailOTPLoginBrowser(t, r)
					if len(body) != 3 || body["flowID"] != loginFlow || body["sendCommandID"] != emailOTPLoginCommand || body["code"] != "001234" || r.Header.Get("Idempotency-Key") != "" {
						t.Error("OTP signin changed the original flow, Send command or code")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "synthetic-session-custody", Path: "/", Secure: true, HttpOnly: true})
					w.Header().Set("X-CSRF-Token", "synthetic-synchronizer")
					if status == http.StatusTemporaryRedirect {
						w.Header().Set("Location", "https://foreign.invalid/private")
					}
					w.WriteHeader(status)
					io.WriteString(w, "unaltered-native-signin-response")
				default:
					t.Error("OTP login called an alternate route")
				}
			}))
			t.Cleanup(server.Close)
			writeMailProfile(t, directory, "verification.json", "private@example.invalid", "", server.URL+"/email/confirm?token=synthetic-verification", time.Now().Add(time.Minute))
			writeVerificationMail(t, directory, "expired-code.json", "private@example.invalid", "000001", time.Now().Add(-time.Minute))
			writeVerificationMail(t, directory, "other-code.json", "other@example.invalid", "999999", time.Now().Add(time.Minute))
			request := emailOTPLoginRequest(t, server, directory)
			originalTransport, originalJar := request.Client.Transport, request.Client.Jar
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestEmailOTPLogin(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("finite email OTP dialog failed")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
				t.Fatal("OTP response lost its complete-dialog deadline")
			}
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != "unaltered-native-signin-response" || response.StatusCode != status || response.Request.URL.String() != server.URL+"/v1/otp/signin" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("X-CSRF-Token") != "synthetic-synchronizer" {
				t.Fatal("OTP login consumed or reconstructed the final native response")
			}
			if calls.Load() != 3 || request.Client.Transport != originalTransport || request.Client.Jar != originalJar || request.Client.Timeout != 0 {
				t.Fatal("OTP dialog retried or replaced caller browser configuration")
			}
			origin, _ := url.Parse(server.URL)
			if len(originalJar.Cookies(origin)) != 3 {
				t.Fatal("OTP dialog did not preserve the original isolated browser jar")
			}
		})
	}
}

func TestIdentitytestEmailOTPLoginRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.EmailOTPLoginRequest)
	}{
		{"missing client", func(r *identitytest.EmailOTPLoginRequest) { r.Client = nil }},
		{"missing jar", func(r *identitytest.EmailOTPLoginRequest) { r.Client.Jar = nil }},
		{"untrusted transport", func(r *identitytest.EmailOTPLoginRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.EmailOTPLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"foreign origin", func(r *identitytest.EmailOTPLoginRequest) { r.Origin = "https://foreign.invalid:8443" }},
		{"query origin", func(r *identitytest.EmailOTPLoginRequest) { r.Origin += "?" }},
		{"missing capture", func(r *identitytest.EmailOTPLoginRequest) { r.Capture = identitytest.VerificationMailCapture{} }},
		{"missing recipient", func(r *identitytest.EmailOTPLoginRequest) { r.Recipient = "" }},
		{"oversized recipient", func(r *identitytest.EmailOTPLoginRequest) { r.Recipient = strings.Repeat("x", 1025) }},
		{"missing Send key", func(r *identitytest.EmailOTPLoginRequest) { r.SendKey = "" }},
		{"invalid Send key", func(r *identitytest.EmailOTPLoginRequest) { r.SendKey = "private send key" }},
		{"oversized Send key", func(r *identitytest.EmailOTPLoginRequest) { r.SendKey = strings.Repeat("x", 257) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := emailOTPLoginRequest(t, server, privateVerificationMailbox(t))
			test.change(&request)
			response, err := identitytest.IdentitytestEmailOTPLogin(t, context.Background(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("invalid OTP request reached the dialog")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid OTP inputs reached the network")
	}
}

func TestIdentitytestEmailOTPLoginRejectsOldLiveCodeBeforeSending(t *testing.T) {
	directory := privateVerificationMailbox(t)
	writeVerificationMail(t, directory, "old-code.json", "private@example.invalid", "001234", time.Now().Add(time.Minute))
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	response, err := identitytest.IdentitytestEmailOTPLogin(t, context.Background(), emailOTPLoginRequest(t, server, directory))
	var conflict identity.ConflictError
	if response != nil || !errors.As(err, &conflict) || calls.Load() != 0 {
		t.Fatal("an old current code was allowed to masquerade as this dialog's delivery")
	}
}

func TestIdentitytestEmailOTPLoginStopsAfterSafePreauthAndSendFailures(t *testing.T) {
	for _, test := range []struct {
		name, phase, body, want string
		status                  int
	}{
		{"preauth denied", "preauth", `{"error":"private-response"}`, "identitytest: email OTP preauth denied", 403},
		{"preauth unknown", "preauth", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"unknown"}`, "identitytest: email OTP preauth invalid", 200},
		{"preauth invalid flow", "preauth", `{"issued":true,"flowID":"private-flow","commitOutcome":"committed"}`, "identitytest: email OTP preauth invalid", 200},
		{"preauth oversized", "preauth", strings.Repeat("x", 16385), "identitytest: email OTP preauth invalid", 200},
		{"Send denied", "send", `{"error":"private-response"}`, "identitytest: email OTP Send denied", 503},
		{"Send not accepted", "send", `{"accepted":false,"commandID":"` + emailOTPLoginCommand + `","commitOutcome":"committed"}`, "identitytest: email OTP Send invalid", 202},
		{"Send unknown", "send", `{"accepted":true,"commandID":"` + emailOTPLoginCommand + `","commitOutcome":"unknown"}`, "identitytest: email OTP Send invalid", 202},
		{"Send invalid command", "send", `{"accepted":true,"commandID":"private-command","commitOutcome":"committed"}`, "identitytest: email OTP Send invalid", 202},
		{"Send error", "send", `{"accepted":true,"commandID":"` + emailOTPLoginCommand + `","commitOutcome":"committed","error":"private-response"}`, "identitytest: email OTP Send invalid", 202},
		{"Send trailing JSON", "send", `{"accepted":true,"commandID":"` + emailOTPLoginCommand + `","commitOutcome":"committed"} {}`, "identitytest: email OTP Send invalid", 202},
		{"Send oversized", "send", strings.Repeat("x", 16385), "identitytest: email OTP Send invalid", 202},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/v1/session/preauth-issue" && test.phase == "send" {
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
					return
				}
				if r.URL.Path == "/v1/otp/signin" {
					t.Error("OTP signin ran after a prerequisite failed")
				}
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			response, err := identitytest.IdentitytestEmailOTPLogin(t, context.Background(), emailOTPLoginRequest(t, server, privateVerificationMailbox(t)))
			wantCalls := int32(1)
			if test.phase == "send" {
				wantCalls = 2
			}
			if response != nil || err == nil || err.Error() != test.want || calls.Load() != wantCalls {
				t.Fatal("OTP prerequisite failure was retried, disclosed or misclassified")
			}
		})
	}
}

func TestIdentitytestEmailOTPLoginDoesNotFollowPrerequisiteRedirects(t *testing.T) {
	for _, at := range []string{"/v1/session/preauth-issue", "/v1/otp/send"} {
		t.Run(at, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == at {
					http.Redirect(w, r, "https://foreign.invalid/private", http.StatusTemporaryRedirect)
					return
				}
				io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
			}))
			t.Cleanup(server.Close)
			request := emailOTPLoginRequest(t, server, privateVerificationMailbox(t))
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestEmailOTPLogin(t, context.Background(), request)
			wantCalls := int32(1)
			if at == "/v1/otp/send" {
				wantCalls = 2
			}
			if response != nil || err == nil || calls.Load() != wantCalls {
				t.Fatal("OTP prerequisite redirect was followed or retried")
			}
		})
	}
}

func TestIdentitytestEmailOTPLoginCancellationAndCleanup(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestEmailOTPLogin(owner, context.Background(), identitytest.EmailOTPLoginRequest{})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("OTP login accepted an absent test owner")
		}
	}
	response, err := identitytest.IdentitytestEmailOTPLogin(t, nil, identitytest.EmailOTPLoginRequest{})
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("OTP login accepted an absent context")
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("private-cancellation-cause"))
	response, err = identitytest.IdentitytestEmailOTPLogin(t, ctx, identitytest.EmailOTPLoginRequest{})
	if response != nil || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "private") {
		t.Fatal("OTP login lost cancellation or disclosed its cause")
	}

	directory := privateVerificationMailbox(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		switch r.URL.Path {
		case "/v1/session/preauth-issue":
			io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
		case "/v1/otp/send":
			writeVerificationMail(t, directory, "code.json", "private@example.invalid", "001234", time.Now().Add(time.Minute))
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"accepted":true,"commandID":"`+emailOTPLoginCommand+`","commitOutcome":"committed"}`)
		case "/v1/otp/signin":
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	}))
	t.Cleanup(server.Close)
	t.Run("owner", func(t *testing.T) {
		response, err = identitytest.IdentitytestEmailOTPLogin(t, context.Background(), emailOTPLoginRequest(t, server, directory))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("OTP response was canceled before caller adoption")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("OTP response outlived test cleanup")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("OTP test cleanup did not close the final response")
	}
}

func TestIdentitytestEmailOTPLoginWaitHonorsCallerDeadlineWithoutSignin(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/v1/session/preauth-issue" {
			io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
			return
		}
		if r.URL.Path != "/v1/otp/send" {
			t.Error("OTP signin ran without a delivered code")
		}
		w.WriteHeader(http.StatusAccepted)
		io.WriteString(w, `{"accepted":true,"commandID":"`+emailOTPLoginCommand+`","commitOutcome":"committed"}`)
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	response, err := identitytest.IdentitytestEmailOTPLogin(t, ctx, emailOTPLoginRequest(t, server, privateVerificationMailbox(t)))
	if response != nil || !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 2 {
		t.Fatal("missing delivery did not stop at the original deadline without signin")
	}
}

func TestEmailOTPLoginRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.EmailOTPLoginRequest{Origin: "https://private.invalid:8443", Recipient: "private@example.invalid", SendKey: "private-send-key"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("OTP request formatting disclosed fixture bindings")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("OTP request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("OTP request allowed implicit text export")
	}
}

func emailOTPLoginRequest(t testing.TB, server *httptest.Server, directory string) identitytest.EmailOTPLoginRequest {
	t.Helper()
	password := passwordLoginRequest(t, server)
	return identitytest.EmailOTPLoginRequest{Client: password.Client, Origin: password.Origin, Recipient: "private@example.invalid", SendKey: "stable-private-send-key", Capture: newVerificationCapture(t, directory)}
}

func assertEmailOTPLoginBrowser(t testing.TB, r *http.Request) {
	t.Helper()
	for name, want := range map[string]string{"__Host-identity_flow": "synthetic-flow-custody", "__Host-device": "synthetic-device-custody"} {
		cookie, err := r.Cookie(name)
		if err != nil || cookie.Value != want {
			t.Error("OTP dialog lost original browser flow or device custody")
		}
	}
}
