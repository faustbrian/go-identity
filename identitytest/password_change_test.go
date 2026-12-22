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

const changeSynchronizer = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"

func passwordChangeVerification() string {
	return fmt.Sprintf(`{"verified":true,"commandID":%q,"commitOutcome":"committed","proof":{"proofID":%q,"purpose":"identity.password.verify","action":"identity.password.change","audience":"local-password-change","issuedAt":%q,"expiresAt":%q}}`, loginFlow, loginFlow, time.Now().Add(-time.Second).UTC().Format(time.RFC3339Nano), time.Now().Add(time.Minute).UTC().Format(time.RFC3339Nano))
}

func TestIdentitytestPasswordChangePreservesOriginalBrowserAndFinalResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("change-status-%d", status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				cookie, cookieErr := r.Cookie("__Host-session")
				device, deviceErr := r.Cookie("__Host-identity_device")
				if r.Method != http.MethodPost || r.URL.RawQuery != "" || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || len(r.Header.Values("X-CSRF-Token")) != 1 || r.Header.Get("X-CSRF-Token") != changeSynchronizer || cookieErr != nil || cookie.Value != "synthetic-original-session" || deviceErr != nil || device.Value != "synthetic-original-device" {
					t.Error("password change replaced the original browser, synchronizer or request policy")
				}
				var body map[string]string
				if json.NewDecoder(r.Body).Decode(&body) != nil {
					t.Error("password change did not send JSON")
				}
				switch r.URL.Path {
				case "/v1/password/verify":
					if len(body) != 4 || body["password"] != "synthetic-private-current-password" || body["purpose"] != "identity.password.verify" || body["action"] != "identity.password.change" || body["audience"] != "local-password-change" || len(r.Header.Values("Idempotency-Key")) != 0 {
						t.Error("verification did not preserve the fixed native password-change target")
					}
					io.WriteString(w, passwordChangeVerification())
				case "/v1/password/change":
					if len(body) != 3 || body["proofID"] != loginFlow || body["newPassword"] != "synthetic-private-new-password" || body["sessionDisposition"] != "revoke-other" || len(r.Header.Values("Idempotency-Key")) != 1 || r.Header.Get("Idempotency-Key") != "stable-private-change-key" {
						t.Error("replacement lost the original proof, key or unmodified password")
					}
					w.Header().Set("Location", "https://foreign.invalid/private")
					w.Header().Set("X-Native-Outcome", "retained")
					w.WriteHeader(status)
					io.WriteString(w, "unchanged-native-change")
				default:
					t.Error("password change used a route outside the two public endpoints")
				}
			}))
			t.Cleanup(server.Close)
			request := passwordChangeFixtureRequest(t, server)
			transport, jar := request.Client.Transport, request.Client.Jar
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestPasswordChange(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("finite password-change dialog failed")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			body, readErr := io.ReadAll(response.Body)
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || readErr != nil || string(body) != "unchanged-native-change" || response.StatusCode != status || response.Header.Get("X-Native-Outcome") != "retained" || response.Request.URL.String() != server.URL+"/v1/password/change" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("password change consumed, reconstructed or unbounded the native response")
			}
			if calls.Load() != 2 || request.Client.Transport != transport || request.Client.Jar != jar || request.Client.Timeout != 0 || response.Request.GetBody != nil {
				t.Fatal("password change retried, made the keyed body replayable or mutated caller configuration")
			}
		})
	}
}

func TestIdentitytestPasswordChangeVerificationFailureNeverSubmitsReplacement(t *testing.T) {
	valid := passwordChangeVerification()
	for _, test := range []struct {
		name, body, header string
		status             int
	}{
		{"denied", `{"error":"synthetic-private-error"}`, "", http.StatusForbidden},
		{"redirect", "", "Location", http.StatusTemporaryRedirect},
		{"not verified", strings.Replace(valid, `"verified":true`, `"verified":false`, 1), "", http.StatusOK},
		{"unknown commit", strings.Replace(valid, `"committed"`, `"unknown"`, 1), "", http.StatusOK},
		{"no proof", `{"verified":true,"commitOutcome":"committed"}`, "", http.StatusOK},
		{"bad proof", strings.Replace(valid, loginFlow, "synthetic-private-proof!", -1), "", http.StatusOK},
		{"foreign scope", strings.Replace(valid, "local-password-change", "foreign-audience", 1), "", http.StatusOK},
		{"foreign action", strings.Replace(valid, "identity.password.change", "identity.account.delete", 1), "", http.StatusOK},
		{"foreign purpose", strings.Replace(valid, "identity.password.verify", "foreign-purpose", 1), "", http.StatusOK},
		{"contradictory error", strings.Replace(valid, `"verified":true`, `"verified":true,"error":"synthetic-private-error"`, 1), "", http.StatusOK},
		{"trailing JSON", valid + ` {}`, "", http.StatusOK},
		{"oversized", strings.Repeat("x", 16385), "", http.StatusOK},
		{"new browser custody", valid, "Set-Cookie", http.StatusOK},
		{"new synchronizer", valid, "X-CSRF-Token", http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/password/verify" {
					t.Error("failed verification submitted a replacement password")
				}
				if test.header == "Set-Cookie" {
					http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "synthetic-private-custody", Path: "/", Secure: true, HttpOnly: true})
				} else if test.header != "" {
					w.Header().Set(test.header, "synthetic-private-custody")
				}
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			request := passwordChangeFixtureRequest(t, server)
			response, err := identitytest.IdentitytestPasswordChange(t, context.Background(), request)
			if response != nil || err == nil || strings.Contains(err.Error(), "synthetic-private") || calls.Load() != 1 {
				t.Fatal("verification failure escaped the safe finite boundary")
			}
			origin, _ := url.Parse(server.URL)
			for _, cookie := range request.Client.Jar.Cookies(origin) {
				if cookie.Name == "__Host-session" && cookie.Value != "synthetic-original-session" {
					t.Fatal("rejected verification replaced the original session cookie")
				}
			}
		})
	}
}

func TestIdentitytestPasswordChangeRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.PasswordChangeRequest)
	}{
		{"no client", func(r *identitytest.PasswordChangeRequest) { r.Client = nil }},
		{"no jar", func(r *identitytest.PasswordChangeRequest) { r.Client.Jar = nil }},
		{"default transport", func(r *identitytest.PasswordChangeRequest) { r.Client.Transport = nil }},
		{"unverified TLS", func(r *identitytest.PasswordChangeRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"proxy", func(r *identitytest.PasswordChangeRequest) {
			r.Client.Transport.(*http.Transport).Proxy = http.ProxyFromEnvironment
		}},
		{"foreign origin", func(r *identitytest.PasswordChangeRequest) { r.Origin = "https://example.invalid:8443" }},
		{"origin path", func(r *identitytest.PasswordChangeRequest) { r.Origin += "/" }},
		{"no current password", func(r *identitytest.PasswordChangeRequest) { r.CurrentPassword = "" }},
		{"no replacement", func(r *identitytest.PasswordChangeRequest) { r.NewPassword = "" }},
		{"invalid UTF-8 current password", func(r *identitytest.PasswordChangeRequest) { r.CurrentPassword = "\xff" }},
		{"invalid UTF-8 replacement", func(r *identitytest.PasswordChangeRequest) { r.NewPassword = "\xff" }},
		{"expanded verification JSON", func(r *identitytest.PasswordChangeRequest) { r.CurrentPassword = strings.Repeat("\x00", 3000) }},
		{"expanded replacement JSON", func(r *identitytest.PasswordChangeRequest) { r.NewPassword = strings.Repeat("\x00", 3000) }},
		{"oversized replacement", func(r *identitytest.PasswordChangeRequest) { r.NewPassword = strings.Repeat("x", 16385) }},
		{"no session disposition", func(r *identitytest.PasswordChangeRequest) { r.SessionDisposition = "" }},
		{"aliased session disposition", func(r *identitytest.PasswordChangeRequest) { r.SessionDisposition = "none" }},
		{"no synchronizer", func(r *identitytest.PasswordChangeRequest) { r.Synchronizer = "" }},
		{"bad synchronizer", func(r *identitytest.PasswordChangeRequest) { r.Synchronizer = "synthetic-private\r\nheader" }},
		{"no request key", func(r *identitytest.PasswordChangeRequest) { r.RequestKey = "" }},
		{"invalid request key", func(r *identitytest.PasswordChangeRequest) { r.RequestKey = "synthetic-private\r\nheader" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := passwordChangeFixtureRequest(t, server)
			test.change(&request)
			response, err := identitytest.IdentitytestPasswordChange(t, context.Background(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("invalid password change reached the native dialog")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid input reached the network")
	}
}

func TestIdentitytestPasswordChangeCancellationAndCleanup(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		response, err := identitytest.IdentitytestPasswordChange(owner, context.Background(), identitytest.PasswordChangeRequest{})
		var invalid identity.InvalidInputError
		if response != nil || !errors.As(err, &invalid) {
			t.Fatal("password change accepted absent test ownership")
		}
	}
	response, err := identitytest.IdentitytestPasswordChange(t, nil, identitytest.PasswordChangeRequest{})
	var invalid identity.InvalidInputError
	if response != nil || !errors.As(err, &invalid) {
		t.Fatal("password change accepted absent context ownership")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	response, err = identitytest.IdentitytestPasswordChange(t, ctx, identitytest.PasswordChangeRequest{})
	if response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("password change lost original cancellation")
	}

	for _, stalledAt := range []string{"/v1/password/verify", "/v1/password/change"} {
		t.Run(stalledAt, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if r.URL.Path == stalledAt {
					<-r.Context().Done()
					return
				}
				io.WriteString(w, passwordChangeVerification())
			}))
			t.Cleanup(server.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			response, err := identitytest.IdentitytestPasswordChange(t, ctx, passwordChangeFixtureRequest(t, server))
			if response != nil || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("password change lost the earlier deadline")
			}
		})
	}

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/v1/password/verify" {
			io.WriteString(w, passwordChangeVerification())
			return
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	t.Run("final body lifetime", func(t *testing.T) {
		response, err = identitytest.IdentitytestPasswordChange(t, context.Background(), passwordChangeFixtureRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("password change canceled the response before caller ownership")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel final response IO")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the credential-bearing body")
	}
}

func TestPasswordChangeRequestRedactsFormattingAndSerialization(t *testing.T) {
	request := identitytest.PasswordChangeRequest{Origin: "https://private.invalid:8443", CurrentPassword: "synthetic-private-current", NewPassword: "synthetic-private-new", Synchronizer: "synthetic-private-csrf", RequestKey: "synthetic-private-key"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%+v", request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("password-change formatting disclosed private inputs")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("password-change request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("password-change request allowed implicit text export")
	}
}

func passwordChangeFixtureRequest(t testing.TB, server *httptest.Server) identitytest.PasswordChangeRequest {
	t.Helper()
	login := passwordLoginRequest(t, server)
	origin, _ := url.Parse(server.URL)
	login.Client.Jar.SetCookies(origin, []*http.Cookie{
		{Name: "__Host-session", Value: "synthetic-original-session", Path: "/", Secure: true, HttpOnly: true},
		{Name: "__Host-identity_device", Value: "synthetic-original-device", Path: "/", Secure: true, HttpOnly: true},
	})
	return identitytest.PasswordChangeRequest{Client: login.Client, Origin: server.URL, CurrentPassword: "synthetic-private-current-password", NewPassword: "synthetic-private-new-password", SessionDisposition: "revoke-other", Synchronizer: changeSynchronizer, RequestKey: "stable-private-change-key"}
}
