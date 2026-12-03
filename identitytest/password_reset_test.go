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

const (
	resetRequestCommand  = "AAAAAAAAAAAAAAAAAAAAAg"
	resetCompleteCommand = "AAAAAAAAAAAAAAAAAAAAAw"
	resetDurableCommand  = "AAAAAAAAAAAAAAAAAAAABA"
	resetFixtureToken    = "synthetic-private-reset-proof-with-32-bytes"
)

func resetRequestAcknowledgement(attempt, command, outcome string, accepted bool) string {
	return fmt.Sprintf(`{"accepted":%t,"commandID":%q,"commitOutcome":%q,"recovery":{"attemptID":%q,"tenantID":"fixture-tenant","actorID":"fixture-actor","actorKind":"service-account"}}`, accepted, command, outcome, attempt)
}

func TestIdentitytestPasswordResetPreservesNativeCommandsBrowserAndResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("completion-status-%d", status), func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				cookie, cookieErr := r.Cookie("__Host-identity_device")
				if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != "" || r.URL.RawQuery != "" || cookieErr != nil || cookie.Value != "synthetic-existing-device" {
					t.Error("reset changed the native request envelope or original browser")
				}
				var body map[string]string
				if json.NewDecoder(r.Body).Decode(&body) != nil {
					t.Error("reset did not send JSON")
				}
				switch r.URL.Path {
				case "/v1/password/reset-request":
					if len(body) != 3 || body["commandID"] != resetRequestCommand || body["identifier"] != "private@example.invalid" || body["callbackURL"] != "https://"+r.Host+"/reset" || len(r.Header.Values("Idempotency-Key")) != 1 || r.Header.Get("Idempotency-Key") != "stable-private-reset-key" {
						t.Error("reset request replaced caller command, key, identifier or fixed callback")
					}
					writeMailProfile(t, directory, "fresh-reset.json", "private@example.invalid", "", "https://"+r.Host+"/password/reset?token="+resetFixtureToken, time.Now().Add(time.Minute))
					io.WriteString(w, resetRequestAcknowledgement(resetRequestCommand, resetDurableCommand, "committed", true))
				case "/v1/password/reset-complete":
					if len(body) != 3 || body["commandID"] != resetCompleteCommand || body["token"] != resetFixtureToken || body["newPassword"] != "synthetic-private-new-password" || len(r.Header.Values("Idempotency-Key")) != 0 {
						t.Error("reset completion replaced proof, password or caller command, or added a forbidden retry key")
					}
					if status == http.StatusTemporaryRedirect {
						w.Header().Set("Location", "https://foreign.invalid/private")
					}
					w.WriteHeader(status)
					io.WriteString(w, "unchanged-native-completion")
				default:
					t.Error("reset called an alternate route or issued an unnecessary preauth")
				}
			}))
			t.Cleanup(server.Close)
			writeMailProfile(t, directory, "signup.json", "private@example.invalid", "", server.URL+"/email/confirm?token=synthetic-signup-proof", time.Now().Add(time.Minute))
			writeVerificationMail(t, directory, "otp.json", "private@example.invalid", "001234", time.Now().Add(time.Minute))
			writeMailProfile(t, directory, "expired-reset.json", "private@example.invalid", "", server.URL+"/password/reset?token=expired", time.Now().Add(-time.Minute))
			writeMailProfile(t, directory, "other-reset.json", "other@example.invalid", "", server.URL+"/password/reset?token=other", time.Now().Add(time.Minute))
			request := passwordResetFixtureRequest(t, server, directory)
			transport, jar := request.Client.Transport, request.Client.Jar
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestPasswordReset(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("finite reset dialog failed")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			body, readErr := io.ReadAll(response.Body)
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || readErr != nil || string(body) != "unchanged-native-completion" || response.StatusCode != status || response.Request.URL.String() != server.URL+"/v1/password/reset-complete" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("reset consumed, reconstructed or unbounded the native response")
			}
			if calls.Load() != 2 || request.Client.Transport != transport || request.Client.Jar != jar || request.Client.Timeout != 0 {
				t.Fatal("reset retried or replaced caller browser configuration")
			}
		})
	}
}

func TestIdentitytestPasswordResetRejectsInvalidInputBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.PasswordResetRequest)
	}{
		{"missing client", func(r *identitytest.PasswordResetRequest) { r.Client = nil }},
		{"missing jar", func(r *identitytest.PasswordResetRequest) { r.Client.Jar = nil }},
		{"unverified TLS", func(r *identitytest.PasswordResetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"foreign certificate identity", func(r *identitytest.PasswordResetRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "foreign.invalid"
		}},
		{"foreign origin", func(r *identitytest.PasswordResetRequest) { r.Origin = "https://foreign.invalid:8443" }},
		{"query origin", func(r *identitytest.PasswordResetRequest) { r.Origin += "?" }},
		{"missing capture", func(r *identitytest.PasswordResetRequest) { r.Capture = identitytest.VerificationMailCapture{} }},
		{"missing recipient", func(r *identitytest.PasswordResetRequest) { r.Recipient = "" }},
		{"oversized recipient", func(r *identitytest.PasswordResetRequest) { r.Recipient = strings.Repeat("x", 1025) }},
		{"missing password", func(r *identitytest.PasswordResetRequest) { r.NewPassword = "" }},
		{"expanded password", func(r *identitytest.PasswordResetRequest) { r.NewPassword = strings.Repeat("\x00", 3000) }},
		{"missing request key", func(r *identitytest.PasswordResetRequest) { r.RequestKey = "" }},
		{"invalid request key", func(r *identitytest.PasswordResetRequest) { r.RequestKey = "private key" }},
		{"missing request command", func(r *identitytest.PasswordResetRequest) { r.RequestCommandID = "" }},
		{"invalid request command", func(r *identitytest.PasswordResetRequest) { r.RequestCommandID = "private-command" }},
		{"missing completion command", func(r *identitytest.PasswordResetRequest) { r.CompleteCommandID = "" }},
		{"invalid completion command", func(r *identitytest.PasswordResetRequest) { r.CompleteCommandID = "private-command" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := passwordResetFixtureRequest(t, server, privateVerificationMailbox(t))
			test.change(&request)
			response, err := identitytest.IdentitytestPasswordReset(t, context.Background(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("invalid reset input reached the dialog")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid reset inputs reached the network")
	}
}

func TestIdentitytestPasswordResetRejectsStaleOrUnsafeProof(t *testing.T) {
	for _, test := range []struct {
		name, body string
		before     bool
		duplicate  bool
	}{
		{"existing reset", "/password/reset?token=" + resetFixtureToken, true, false},
		{"ambiguous resets", "/password/reset?token=" + resetFixtureToken, false, true},
		{"duplicate token", "/password/reset?token=" + resetFixtureToken + "&token=other", false, false},
		{"fragment", "/password/reset?token=" + resetFixtureToken + "#private", false, false},
		{"wrong endpoint", "/other?token=" + resetFixtureToken, false, false},
		{"malformed signup", "/email/confirm?token=a&token=b", false, false},
		{"short reset proof", "/password/reset?token=short", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/password/reset-request" {
					t.Error("unsafe proof reached completion")
				}
				writeMailProfile(t, directory, "candidate.json", "private@example.invalid", "", "https://"+r.Host+test.body, time.Now().Add(time.Minute))
				if test.duplicate {
					writeMailProfile(t, directory, "duplicate.json", "private@example.invalid", "", "https://"+r.Host+test.body, time.Now().Add(time.Minute))
				}
				io.WriteString(w, resetRequestAcknowledgement(resetRequestCommand, resetDurableCommand, "committed", true))
			}))
			t.Cleanup(server.Close)
			if test.before {
				writeMailProfile(t, directory, "existing.json", "private@example.invalid", "", server.URL+test.body, time.Now().Add(time.Minute))
			}
			response, err := identitytest.IdentitytestPasswordReset(t, context.Background(), passwordResetFixtureRequest(t, server, directory))
			wantCalls := int32(1)
			if test.before {
				wantCalls = 0
			}
			var conflict identity.ConflictError
			if response != nil || !errors.As(err, &conflict) || calls.Load() != wantCalls {
				t.Fatal("stale, malformed or ambiguous proof was accepted")
			}
		})
	}
}

func TestIdentitytestPasswordResetStopsAfterUnacceptedRequest(t *testing.T) {
	for _, test := range []struct {
		name, body string
		status     int
	}{
		{"denied", `{"error":"private-response"}`, 403},
		{"redirect", `private-response`, 307},
		{"unknown", resetRequestAcknowledgement(resetRequestCommand, resetDurableCommand, "unknown", true), 200},
		{"not accepted", resetRequestAcknowledgement(resetRequestCommand, resetDurableCommand, "committed", false), 200},
		{"wrong attempt despite echoed command", resetRequestAcknowledgement(resetCompleteCommand, resetRequestCommand, "committed", true), 200},
		{"invalid durable command", resetRequestAcknowledgement(resetRequestCommand, "invalid", "committed", true), 200},
		{"missing recovery", `{"accepted":true,"commandID":"` + resetRequestCommand + `","commitOutcome":"committed"}`, 200},
		{"response error", strings.TrimSuffix(resetRequestAcknowledgement(resetRequestCommand, resetDurableCommand, "committed", true), "}") + `,"error":"private-response"}`, 200},
		{"trailing JSON", resetRequestAcknowledgement(resetRequestCommand, resetDurableCommand, "committed", true) + ` {}`, 200},
		{"oversized", strings.Repeat("x", 16385), 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/password/reset-request" {
					t.Error("failed prerequisite reached completion")
				}
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			response, err := identitytest.IdentitytestPasswordReset(t, context.Background(), passwordResetFixtureRequest(t, server, privateVerificationMailbox(t)))
			if response != nil || err == nil || strings.Contains(err.Error(), "private-response") || calls.Load() != 1 {
				t.Fatal("reset retried or disclosed an unaccepted request")
			}
		})
	}
}

func TestIdentitytestPasswordResetCancellationAndRequestRedaction(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, resetRequestAcknowledgement(resetRequestCommand, resetDurableCommand, "committed", true))
	}))
	t.Cleanup(server.Close)
	request := passwordResetFixtureRequest(t, server, privateVerificationMailbox(t))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	response, err := identitytest.IdentitytestPasswordReset(t, ctx, request)
	if response != nil || !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
		t.Fatal("reset mail wait did not respect caller cancellation")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if got := fmt.Sprintf(format, request); got != "identitytest.PasswordResetRequest([REDACTED])" {
			t.Fatal("reset request diagnostic disclosed fixture custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || len(data) != 0 {
		t.Fatal("reset request allowed credential serialization")
	}
	if data, err := request.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("reset request allowed textual credential serialization")
	}
}

func passwordResetFixtureRequest(t testing.TB, server *httptest.Server, directory string) identitytest.PasswordResetRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	origin, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal("invalid test origin")
	}
	login.Client.Jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-identity_device", Value: "synthetic-existing-device", Path: "/", Secure: true, HttpOnly: true}})
	capture, err := identitytest.NewVerificationMailCapture(t, directory)
	if err != nil {
		t.Fatal("private reset capture failed")
	}
	return identitytest.PasswordResetRequest{Client: login.Client, Origin: server.URL, Recipient: "private@example.invalid", NewPassword: "synthetic-private-new-password", RequestKey: "stable-private-reset-key", RequestCommandID: identity.CommandID(resetRequestCommand), CompleteCommandID: identity.CommandID(resetCompleteCommand), Capture: capture}
}
