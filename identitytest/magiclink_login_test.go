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

const (
	magicLinkRequestCommand = "AAAAAAAAAAAAAAAAAAAAAg"
	magicLinkConsumeCommand = "AAAAAAAAAAAAAAAAAAAAAw"
	magicLinkDurableCommand = "AAAAAAAAAAAAAAAAAAAABA"
	magicLinkFixtureToken   = "synthetic-private-magic-link-proof-with-32-bytes"
)

func TestIdentitytestMagicLinkLoginPreservesPublicDialogAndResponse(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("consume-status-%d", status), func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.Header.Get("Origin") != "https://"+r.Host || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.URL.RawQuery != "" {
					t.Error("magic-link dialog changed the public request envelope")
				}
				var body map[string]any
				if json.NewDecoder(r.Body).Decode(&body) != nil {
					t.Error("magic-link dialog did not send JSON")
				}
				switch r.URL.Path {
				case "/v1/session/preauth-issue":
					if len(body) != 1 || body["method"] != "magic-link" || r.Header.Get("Idempotency-Key") != "" {
						t.Error("magic-link preauth did not select the native method")
					}
					writeMagicLinkPreauth(w)
				case "/v1/magic-link/request":
					assertMagicLinkBrowser(t, r)
					if len(body) != 5 || body["commandID"] != magicLinkRequestCommand || body["preAuthID"] != loginFlow || body["email"] != "private@example.invalid" || body["intent"] != "signin-only" || body["callbackURL"] != "https://"+r.Host+"/magic/complete" || len(r.Header.Values("Idempotency-Key")) != 1 || r.Header.Get("Idempotency-Key") != "stable-private-magic-link-key" {
						t.Error("magic-link initiation changed its original inputs")
					}
					writeMailProfile(t, directory, "delivered.json", "private@example.invalid", "", "https://"+r.Host+"/magic#token="+magicLinkFixtureToken, time.Now().Add(time.Minute))
					io.WriteString(w, magicLinkAcknowledgement())
				case "/v1/magic-link/consume":
					assertMagicLinkBrowser(t, r)
					if len(body) != 4 || body["commandID"] != magicLinkConsumeCommand || body["preAuthID"] != loginFlow || body["token"] != magicLinkFixtureToken || body["callbackURL"] != "https://"+r.Host+"/magic/complete" || r.Header.Get("Idempotency-Key") != "" {
						t.Error("magic-link consumption changed proof, original flow or consume command")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "synthetic-session-custody", Path: "/", Secure: true, HttpOnly: true})
					w.Header().Set("X-CSRF-Token", "synthetic-synchronizer")
					if status == http.StatusTemporaryRedirect {
						w.Header().Set("Location", "https://foreign.invalid/private")
					}
					w.WriteHeader(status)
					io.WriteString(w, "unchanged-native-consume")
				default:
					t.Error("magic-link dialog called an alternate route or landing URL")
				}
			}))
			t.Cleanup(server.Close)
			writeMailProfile(t, directory, "signup.json", "private@example.invalid", "", server.URL+"/email/confirm?token=synthetic-signup-proof", time.Now().Add(time.Minute))
			writeMailProfile(t, directory, "code.json", "private@example.invalid", "Verification", "001234", time.Now().Add(time.Minute))
			writeMailProfile(t, directory, "other.json", "other@example.invalid", "", server.URL+"/magic#token=other", time.Now().Add(time.Minute))
			writeMailProfile(t, directory, "expired.json", "private@example.invalid", "", server.URL+"/magic#token=expired", time.Now().Add(-time.Minute))
			request := magicLinkFixtureRequest(t, server, directory)
			transport, jar := request.Client.Transport, request.Client.Jar
			request.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy was invoked"); return nil }
			response, err := identitytest.IdentitytestMagicLinkLogin(t, context.Background(), request)
			if err != nil || response == nil {
				t.Fatal("finite magic-link dialog failed")
			}
			defer response.Body.Close()
			deadline, bounded := response.Request.Context().Deadline()
			body, readErr := io.ReadAll(response.Body)
			if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || readErr != nil || string(body) != "unchanged-native-consume" || response.StatusCode != status || response.Request.URL.String() != server.URL+"/v1/magic-link/consume" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("X-CSRF-Token") != "synthetic-synchronizer" {
				t.Fatal("magic-link helper consumed, reconstructed or unbounded the native response")
			}
			if calls.Load() != 3 || request.Client.Transport != transport || request.Client.Jar != jar || request.Client.Timeout != 0 {
				t.Fatal("magic-link helper retried or replaced browser configuration")
			}
		})
	}
}

func TestIdentitytestMagicLinkLoginRejectsInvalidInputBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, test := range []struct {
		name   string
		change func(*identitytest.MagicLinkLoginRequest)
	}{
		{"missing client", func(r *identitytest.MagicLinkLoginRequest) { r.Client = nil }},
		{"missing jar", func(r *identitytest.MagicLinkLoginRequest) { r.Client.Jar = nil }},
		{"alternate transport", func(r *identitytest.MagicLinkLoginRequest) { r.Client.Transport = loginUnsafeTransport{} }},
		{"unverified TLS", func(r *identitytest.MagicLinkLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"foreign certificate identity", func(r *identitytest.MagicLinkLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.ServerName = "foreign.invalid"
		}},
		{"foreign origin", func(r *identitytest.MagicLinkLoginRequest) { r.Origin = "https://foreign.invalid:8443" }},
		{"missing capture", func(r *identitytest.MagicLinkLoginRequest) { r.Capture = identitytest.VerificationMailCapture{} }},
		{"missing recipient", func(r *identitytest.MagicLinkLoginRequest) { r.Recipient = "" }},
		{"oversized recipient", func(r *identitytest.MagicLinkLoginRequest) { r.Recipient = strings.Repeat("x", 1025) }},
		{"missing request key", func(r *identitytest.MagicLinkLoginRequest) { r.RequestKey = "" }},
		{"invalid request key", func(r *identitytest.MagicLinkLoginRequest) { r.RequestKey = "private key" }},
		{"invalid request command", func(r *identitytest.MagicLinkLoginRequest) { r.RequestCommandID = "private-command" }},
		{"invalid consume command", func(r *identitytest.MagicLinkLoginRequest) { r.ConsumeCommandID = "private-command" }},
		{"same commands", func(r *identitytest.MagicLinkLoginRequest) { r.ConsumeCommandID = r.RequestCommandID }},
		{"missing callback", func(r *identitytest.MagicLinkLoginRequest) { r.CallbackURL = "" }},
		{"foreign callback", func(r *identitytest.MagicLinkLoginRequest) { r.CallbackURL = "https://foreign.invalid/magic/complete" }},
		{"callback query", func(r *identitytest.MagicLinkLoginRequest) { r.CallbackURL += "?" }},
		{"missing delivery endpoint", func(r *identitytest.MagicLinkLoginRequest) { r.DeliveryEndpointURL = "" }},
		{"foreign delivery endpoint", func(r *identitytest.MagicLinkLoginRequest) { r.DeliveryEndpointURL = "https://foreign.invalid/magic" }},
		{"delivery fragment", func(r *identitytest.MagicLinkLoginRequest) { r.DeliveryEndpointURL += "#" }},
		{"delivery encoded path", func(r *identitytest.MagicLinkLoginRequest) { r.DeliveryEndpointURL += "%2fother" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := magicLinkFixtureRequest(t, server, privateVerificationMailbox(t))
			test.change(&request)
			response, err := identitytest.IdentitytestMagicLinkLogin(t, context.Background(), request)
			var invalid identity.InvalidInputError
			if response != nil || !errors.As(err, &invalid) {
				t.Fatal("invalid magic-link input reached the dialog")
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatal("invalid magic-link input reached the network")
	}
}

func TestIdentitytestMagicLinkLoginRejectsStaleAmbiguousOrForeignMail(t *testing.T) {
	for _, test := range []struct {
		name, suffix               string
		before, duplicate, foreign bool
	}{
		{"existing live link", "/magic#token=" + magicLinkFixtureToken, true, false, false},
		{"ambiguous links", "/magic#token=" + magicLinkFixtureToken, false, true, false},
		{"wrong endpoint", "/other#token=" + magicLinkFixtureToken, false, false, false},
		{"query proof", "/magic?token=" + magicLinkFixtureToken, false, false, false},
		{"duplicate token", "/magic#token=" + magicLinkFixtureToken + "&token=other", false, false, false},
		{"foreign origin", "/magic#token=" + magicLinkFixtureToken, false, false, true},
		{"empty token", "/magic#token=", false, false, false},
		{"short token", "/magic#token=short", false, false, false},
		{"encoded token", "/magic#token=%73" + magicLinkFixtureToken, false, false, false},
		{"oversized link", "/magic#token=" + strings.Repeat("x", 2048), false, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			directory := privateVerificationMailbox(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/v1/session/preauth-issue" {
					writeMagicLinkPreauth(w)
					return
				}
				if r.URL.Path != "/v1/magic-link/request" {
					t.Error("unsafe mail reached consumption")
				}
				origin := "https://" + r.Host
				if test.foreign {
					origin = "https://foreign.invalid"
				}
				writeMailProfile(t, directory, "candidate.json", "private@example.invalid", "", origin+test.suffix, time.Now().Add(time.Minute))
				if test.duplicate {
					writeMailProfile(t, directory, "duplicate.json", "private@example.invalid", "", origin+test.suffix, time.Now().Add(time.Minute))
				}
				io.WriteString(w, magicLinkAcknowledgement())
			}))
			t.Cleanup(server.Close)
			if test.before {
				writeMailProfile(t, directory, "existing.json", "private@example.invalid", "", server.URL+test.suffix, time.Now().Add(time.Minute))
			}
			response, err := identitytest.IdentitytestMagicLinkLogin(t, context.Background(), magicLinkFixtureRequest(t, server, directory))
			wantCalls := int32(2)
			if test.before {
				wantCalls = 0
			}
			var conflict identity.ConflictError
			if response != nil || !errors.As(err, &conflict) || calls.Load() != wantCalls {
				t.Fatal("stale, ambiguous or unsafe magic-link mail was accepted")
			}
		})
	}
}

func TestIdentitytestMagicLinkLoginStopsAtUnacceptedPrerequisite(t *testing.T) {
	for _, test := range []struct {
		name, phase, body string
		status            int
	}{
		{"preauth denied", "preauth", `private-response`, 403},
		{"preauth unknown", "preauth", `{"issued":true,"flowID":"` + loginFlow + `","commitOutcome":"unknown"}`, 200},
		{"preauth invalid flow", "preauth", `{"issued":true,"flowID":"private-flow","commitOutcome":"committed"}`, 200},
		{"preauth oversized", "preauth", strings.Repeat("x", 16385), 200},
		{"request denied", "request", `private-response`, 503},
		{"request redirect", "request", `private-response`, 307},
		{"request unknown", "request", `{"accepted":true,"commandID":"` + magicLinkDurableCommand + `","commitOutcome":"unknown"}`, 200},
		{"request not accepted", "request", `{"accepted":false,"commandID":"` + magicLinkDurableCommand + `","commitOutcome":"committed"}`, 200},
		{"request invalid command", "request", `{"accepted":true,"commandID":"private-command","commitOutcome":"committed"}`, 200},
		{"request missing command", "request", `{"accepted":true,"commitOutcome":"committed"}`, 200},
		{"request error", "request", strings.TrimSuffix(magicLinkAcknowledgement(), "}") + `,"error":"private-response"}`, 200},
		{"request trailing JSON", "request", magicLinkAcknowledgement() + ` {}`, 200},
		{"request oversized", "request", strings.Repeat("x", 16385), 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if test.phase == "request" && r.URL.Path == "/v1/session/preauth-issue" {
					writeMagicLinkPreauth(w)
					return
				}
				if r.URL.Path == "/v1/magic-link/consume" {
					t.Error("magic-link consumed after a prerequisite failure")
				}
				w.WriteHeader(test.status)
				io.WriteString(w, test.body)
			}))
			t.Cleanup(server.Close)
			response, err := identitytest.IdentitytestMagicLinkLogin(t, context.Background(), magicLinkFixtureRequest(t, server, privateVerificationMailbox(t)))
			wantCalls := int32(1)
			if test.phase == "request" {
				wantCalls = 2
			}
			if response != nil || err == nil || strings.Contains(err.Error(), "private") || calls.Load() != wantCalls {
				t.Fatal("magic-link prerequisite failure continued or disclosed private details")
			}
		})
	}
}

func TestIdentitytestMagicLinkLoginBoundsMailWaitAndRedactsInputs(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path == "/v1/session/preauth-issue" {
			writeMagicLinkPreauth(w)
			return
		}
		io.WriteString(w, magicLinkAcknowledgement())
	}))
	t.Cleanup(server.Close)
	request := magicLinkFixtureRequest(t, server, privateVerificationMailbox(t))
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	response, err := identitytest.IdentitytestMagicLinkLogin(t, ctx, request)
	if response != nil || !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 2 {
		t.Fatal("magic-link mail wait did not preserve the earlier deadline")
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if text := fmt.Sprintf(verb, request); strings.Contains(text, "private") || strings.Contains(text, server.URL) {
			t.Fatal("magic-link input formatting disclosed private fixture data")
		}
	}
	if data, err := json.Marshal(request); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("magic-link request allowed implicit JSON export")
	}
	if data, err := request.MarshalText(); err == nil || strings.Contains(string(data), "private") {
		t.Fatal("magic-link request allowed implicit text export")
	}
}

func magicLinkFixtureRequest(t testing.TB, server *httptest.Server, directory string) identitytest.MagicLinkLoginRequest {
	t.Helper()
	password := passwordLoginRequest(t, server)
	return identitytest.MagicLinkLoginRequest{Client: password.Client, Origin: server.URL, Recipient: "private@example.invalid", CallbackURL: server.URL + "/magic/complete", DeliveryEndpointURL: server.URL + "/magic", RequestKey: "stable-private-magic-link-key", RequestCommandID: magicLinkRequestCommand, ConsumeCommandID: magicLinkConsumeCommand, Capture: newVerificationCapture(t, directory)}
}

func writeMagicLinkPreauth(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-flow-custody", Path: "/", Secure: true, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "__Host-identity_device", Value: "synthetic-device-custody", Path: "/", Secure: true, HttpOnly: true})
	io.WriteString(w, `{"issued":true,"flowID":"`+loginFlow+`","commitOutcome":"committed"}`)
}

func assertMagicLinkBrowser(t testing.TB, r *http.Request) {
	t.Helper()
	for name, want := range map[string]string{"__Host-identity_flow": "synthetic-flow-custody", "__Host-identity_device": "synthetic-device-custody"} {
		cookie, err := r.Cookie(name)
		if err != nil || cookie.Value != want {
			t.Error("magic-link dialog lost original browser flow or device custody")
		}
	}
}

func magicLinkAcknowledgement() string {
	return `{"accepted":true,"commandID":"` + magicLinkDurableCommand + `","commitOutcome":"committed"}`
}
