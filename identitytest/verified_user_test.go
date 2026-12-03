package identitytest_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

const verifiedFixtureUserID = "AAAAAAAAAAAAAAAAAAAAAw"

func TestIdentitytestVerifiedUserUsesOriginalSignupAndCapturedConfirmation(t *testing.T) {
	directory := privateVerificationMailbox(t)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
			t.Error("verified-user fixture changed the native request envelope")
		}
		var body map[string]string
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			t.Error("verified-user fixture did not send JSON")
		}
		switch r.URL.Path {
		case "/v1/session/preauth-issue":
			if len(body) != 1 || body["method"] != "signup" || r.Header.Get("Idempotency-Key") != "" {
				t.Error("verified-user fixture did not select named signup preauth")
			}
			http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-signup-browser", Path: "/", Secure: true, HttpOnly: true})
			io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
		case "/v1/password/signup":
			cookie, err := r.Cookie("__Host-identity_flow")
			if err != nil || cookie.Value != "synthetic-signup-browser" || len(body) != 4 || body["flowID"] != loginFlow || body["email"] != "private@example.invalid" || body["password"] != "synthetic-private-password" || body["callbackURL"] != "https://"+r.Host+"/confirm" || r.Header.Get("Idempotency-Key") != "stable-private-signup-key" {
				t.Error("verified-user fixture replaced original signup custody")
			}
			writeMailProfile(t, directory, "verification.json", "private@example.invalid", "", "https://"+r.Host+"/email/confirm?token=synthetic-verification-token", time.Now().Add(time.Minute))
			io.WriteString(w, `{"verificationRequired":true,"commandID":"`+emailOTPLoginCommand+`","commitOutcome":"committed","replayed":false}`)
		case "/v1/email/verification-confirm":
			cookie, err := r.Cookie("__Host-identity_flow")
			command, commandErr := identity.ParseCommandID(body["commandID"])
			if err != nil || cookie.Value != "synthetic-signup-browser" || commandErr != nil || len(body) != 3 || body["token"] != "synthetic-verification-token" || body["callback"] != "https://"+r.Host+"/confirm" || r.Header.Get("Idempotency-Key") != "" {
				t.Error("verified-user fixture lost original confirmation command, proof or browser")
			}
			json.NewEncoder(w).Encode(map[string]any{"confirmed": true, "commandID": command, "commitOutcome": "committed", "address": map[string]string{"userID": verifiedFixtureUserID, "email": "private@example.invalid"}})
		default:
			t.Error("verified-user fixture invoked an alternate route or attempted signin")
		}
	}))
	t.Cleanup(server.Close)
	request := verifiedUserRequest(t, server, directory)
	transport, jar := request.Client.Transport, request.Client.Jar
	request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
	result, err := identitytest.IdentitytestVerifiedUser(t, context.Background(), request)
	if err != nil || result.UserID != identity.UserID(verifiedFixtureUserID) || calls.Load() != 3 {
		t.Fatal("fixture did not return the exact committed verified subject")
	}
	if request.Client.Transport != transport || request.Client.Jar != jar || request.Client.Timeout != 0 {
		t.Fatal("verified-user fixture replaced caller browser configuration")
	}
}

func TestIdentitytestVerifiedUserRejectsInvalidInputBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.VerifiedUserRequest)
	}{
		{"missing client", func(r *identitytest.VerifiedUserRequest) { r.Client = nil }},
		{"missing jar", func(r *identitytest.VerifiedUserRequest) { r.Client.Jar = nil }},
		{"untrusted transport", func(r *identitytest.VerifiedUserRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.VerifiedUserRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"foreign origin", func(r *identitytest.VerifiedUserRequest) { r.Origin = "https://foreign.invalid:8443" }},
		{"missing recipient", func(r *identitytest.VerifiedUserRequest) { r.Recipient = "" }},
		{"oversized recipient", func(r *identitytest.VerifiedUserRequest) { r.Recipient = strings.Repeat("x", 1025) }},
		{"missing password", func(r *identitytest.VerifiedUserRequest) { r.Password = "" }},
		{"oversized password", func(r *identitytest.VerifiedUserRequest) { r.Password = strings.Repeat("x", 16385) }},
		{"expanded JSON", func(r *identitytest.VerifiedUserRequest) { r.Password = strings.Repeat("\x00", 3000) }},
		{"missing key", func(r *identitytest.VerifiedUserRequest) { r.SignupKey = "" }},
		{"invalid key", func(r *identitytest.VerifiedUserRequest) { r.SignupKey = "private key" }},
		{"missing capture", func(r *identitytest.VerifiedUserRequest) { r.Capture = identitytest.VerificationMailCapture{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := verifiedUserRequest(t, server, privateVerificationMailbox(t))
			test.change(&request)
			result, err := identitytest.IdentitytestVerifiedUser(t, context.Background(), request)
			var invalid identity.InvalidInputError
			if result.UserID != "" || !errors.As(err, &invalid) {
				t.Fatal("invalid fixture input reached the dialog")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid fixture input reached the network")
	}
}

func TestIdentitytestVerifiedUserRejectsExistingLiveVerification(t *testing.T) {
	directory := privateVerificationMailbox(t)
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	writeVerificationMail(t, directory, "old.json", "private@example.invalid", server.URL+"/email/confirm?token=old-private-proof", time.Now().Add(time.Minute))
	result, err := identitytest.IdentitytestVerifiedUser(t, context.Background(), verifiedUserRequest(t, server, directory))
	var conflict identity.ConflictError
	if result.UserID != "" || !errors.As(err, &conflict) || calls.Load() != 0 {
		t.Fatal("preexisting proof was allowed to stand in for fresh signup")
	}
}

func TestIdentitytestVerifiedUserStopsOnFailedPrerequisitesAndConfirmation(t *testing.T) {
	for _, test := range []struct {
		name, phase, body, want string
		status                  int
	}{
		{"preauth denied", "preauth", `{"error":"private-response"}`, "identitytest: verified user preauth denied", 403},
		{"preauth unknown", "preauth", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"unknown"}`, "identitytest: verified user preauth invalid", 200},
		{"signup denied", "signup", `{"error":"private-response"}`, "identitytest: verified user signup denied", 503},
		{"signup unknown", "signup", `{"verificationRequired":true,"commitOutcome":"unknown"}`, "identitytest: verified user signup invalid", 200},
		{"signup replay", "signup", `{"verificationRequired":true,"commandID":"` + emailOTPLoginCommand + `","commitOutcome":"committed","replayed":true}`, "identitytest: verified user signup invalid", 200},
		{"signup missing verification", "signup", `{"verificationRequired":false,"commandID":"` + emailOTPLoginCommand + `","commitOutcome":"committed"}`, "identitytest: verified user signup invalid", 200},
		{"confirmation denied", "confirm", `{"error":"private-response"}`, "identitytest: verified user confirmation denied", 403},
		{"confirmation unknown", "confirm", `{"confirmed":true,"commitOutcome":"unknown"}`, "identitytest: verified user confirmation invalid", 200},
		{"confirmation wrong command", "confirm", `{"confirmed":true,"commandID":"` + emailOTPLoginCommand + `","commitOutcome":"committed","address":{"userID":"` + verifiedFixtureUserID + `"}}`, "identitytest: verified user confirmation invalid", 200},
		{"confirmation bad user", "bad-user", "", "identitytest: verified user confirmation invalid", 200},
		{"confirmation wrong recipient", "wrong-recipient", "", "identitytest: verified user confirmation invalid", 200},
		{"confirmation replay", "replayed", "", "identitytest: verified user confirmation invalid", 200},
		{"confirmation signin", "signin", "", "identitytest: verified user confirmation invalid", 200},
		{"confirmation cookie", "cookie", "", "identitytest: verified user confirmation invalid", 200},
		{"confirmation oversized", "confirm", strings.Repeat("x", 16385), "identitytest: verified user confirmation invalid", 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/v1/session/preauth-issue" && test.phase != "preauth" {
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
					return
				}
				if r.URL.Path == "/v1/password/signup" && test.phase != "signup" {
					writeMailProfile(t, directory, "verification.json", "private@example.invalid", "", "https://"+r.Host+"/email/confirm?token=synthetic-private-proof", time.Now().Add(time.Minute))
					io.WriteString(w, `{"verificationRequired":true,"commandID":"`+emailOTPLoginCommand+`","commitOutcome":"committed"}`)
					return
				}
				if r.URL.Path == "/v1/email/verification-confirm" && test.phase != "confirm" {
					var body map[string]string
					json.NewDecoder(r.Body).Decode(&body)
					out := map[string]any{"confirmed": true, "commandID": body["commandID"], "commitOutcome": "committed", "address": map[string]string{"userID": verifiedFixtureUserID}}
					switch test.phase {
					case "bad-user":
						out["address"] = map[string]string{"userID": "private-noncanonical-user"}
					case "wrong-recipient":
						out["address"] = map[string]string{"userID": verifiedFixtureUserID, "email": "other-private@example.invalid"}
					case "replayed":
						out["replayed"] = true
					case "signin":
						out["signin"] = map[string]bool{"signedIn": true}
					case "cookie":
						http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "private-session", Path: "/", Secure: true})
					}
					json.NewEncoder(w).Encode(out)
					return
				}
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			result, err := identitytest.IdentitytestVerifiedUser(t, context.Background(), verifiedUserRequest(t, server, directory))
			wantCalls := int32(3)
			if test.phase == "preauth" {
				wantCalls = 1
			}
			if test.phase == "signup" {
				wantCalls = 2
			}
			if result.UserID != "" || err == nil || err.Error() != test.want || calls.Load() != wantCalls {
				t.Fatal("fixture accepted, retried or disclosed a failed native stage")
			}
		})
	}
}

func TestIdentitytestVerifiedUserNeverFollowsRedirects(t *testing.T) {
	for _, at := range []string{"/v1/session/preauth-issue", "/v1/password/signup", "/v1/email/verification-confirm"} {
		t.Run(at, func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == at {
					http.Redirect(w, r, "https://foreign.invalid/private", 307)
					return
				}
				if r.URL.Path == "/v1/session/preauth-issue" {
					io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
					return
				}
				writeMailProfile(t, directory, "verification.json", "private@example.invalid", "", "https://"+r.Host+"/email/confirm?token=synthetic-private-proof", time.Now().Add(time.Minute))
				io.WriteString(w, `{"verificationRequired":true,"commandID":"`+emailOTPLoginCommand+`","commitOutcome":"committed"}`)
			}))
			t.Cleanup(server.Close)
			request := verifiedUserRequest(t, server, directory)
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			result, err := identitytest.IdentitytestVerifiedUser(t, context.Background(), request)
			want := int32(1)
			if at == "/v1/password/signup" {
				want = 2
			}
			if at == "/v1/email/verification-confirm" {
				want = 3
			}
			if result.UserID != "" || err == nil || calls.Load() != want {
				t.Fatal("fixture followed or retried a native-stage redirect")
			}
		})
	}
}

func TestIdentitytestVerifiedUserRequiresOwnerAndHonorsCancellation(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		result, err := identitytest.IdentitytestVerifiedUser(owner, context.Background(), identitytest.VerifiedUserRequest{})
		var invalid identity.InvalidInputError
		if result.UserID != "" || !errors.As(err, &invalid) {
			t.Fatal("verified fixture accepted an absent owner")
		}
	}
	result, err := identitytest.IdentitytestVerifiedUser(t, nil, identitytest.VerifiedUserRequest{})
	var invalid identity.InvalidInputError
	if result.UserID != "" || !errors.As(err, &invalid) {
		t.Fatal("verified fixture accepted an absent context")
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("private-cancellation"))
	result, err = identitytest.IdentitytestVerifiedUser(t, ctx, identitytest.VerifiedUserRequest{})
	if result.UserID != "" || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "private") {
		t.Fatal("verified fixture lost cancellation or disclosed its cause")
	}
}

func TestVerifiedUserRequestAndResultRedactDiagnostics(t *testing.T) {
	request := identitytest.VerifiedUserRequest{Origin: "https://private.invalid:8443", Recipient: "private@example.invalid", Password: "private-password", SignupKey: "private-key"}
	for _, printed := range []string{fmt.Sprint(request), fmt.Sprintf("%#v", request), fmt.Sprintf("%+v", &request)} {
		if strings.Contains(printed, "private") {
			t.Fatal("verified fixture request disclosed credential custody")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("verified fixture request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("verified fixture request allowed implicit text export")
	}
	result := identitytest.VerifiedUserResult{UserID: identity.UserID(verifiedFixtureUserID)}
	if printed := fmt.Sprintf("%#v", result); strings.Contains(printed, verifiedFixtureUserID) {
		t.Fatal("verified fixture result traversed identifier custody")
	}
}

func verifiedUserRequest(t testing.TB, server *httptest.Server, directory string) identitytest.VerifiedUserRequest {
	t.Helper()
	password := passwordLoginRequest(t, server)
	return identitytest.VerifiedUserRequest{Client: password.Client, Origin: server.URL, Recipient: "private@example.invalid", Password: password.Password, SignupKey: "stable-private-signup-key", Capture: newVerificationCapture(t, directory)}
}
