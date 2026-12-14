package identitytest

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
	"testing"
	"time"
)

const discoverableLoginTestOptions = `{"publicKey":{"challenge":"b3JpZ2luYWwtY2hhbGxlbmdl","rpId":"identity.example","userVerification":"required"}}`

func TestIdentitytestPasskeyDiscoverableLoginOriginalUsernamelessDialog(t *testing.T) {
	for _, status := range []int{200, 400, 403, 409, 429, 503, 302, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var paths []string
			var borrowed json.RawMessage
			assertion := json.RawMessage(`{"fixture":"original-discoverable-assertion"}`)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				paths = append(paths, r.URL.Path)
				if r.Method != http.MethodPost || r.Host != "identity.example" || r.Header.Get("Origin") != "https://identity.example" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != "" || r.URL.RawQuery != "" {
					t.Error("discoverable login changed the native request envelope")
				}
				var fields map[string]json.RawMessage
				if json.NewDecoder(r.Body).Decode(&fields) != nil {
					t.Error("missing native request body")
				}
				if r.URL.Path == "/v1/session/preauth-issue" {
					if len(fields) != 2 || string(fields["method"]) != `"passkey"` || string(fields["remember"]) != "false" || len(r.Cookies()) != 0 || r.Header.Get("Idempotency-Key") != "" {
						t.Error("discoverable preauth changed the original browser passkey selection")
					}
					passkeyLoginIssueTestFlow(w)
					return
				}
				assertPasskeyLoginTestBrowser(t, r)
				if string(fields["mode"]) != `"discoverable"` || string(fields["flowID"]) != `"`+passkeyLoginTestFlow+`"` {
					t.Error("discoverable login changed mode or original flow")
				}
				if _, present := fields["identifier"]; present {
					t.Error("usernameless login supplied an identifier")
				}
				switch r.URL.Path {
				case "/v1/passkey/signin-options":
					if len(fields) != 2 || r.Header.Get("Idempotency-Key") != "original-options-key" {
						t.Error("discoverable options added authority or changed the caller key")
					}
					io.WriteString(w, passkeyLoginOptionsEnvelope(discoverableLoginTestOptions))
				case "/v1/passkey/signin-verify":
					if len(fields) != 5 || string(fields["commandID"]) != `"`+passkeyLoginTestCommand+`"` || string(fields["ceremonyID"]) != `"`+passkeyLoginTestCeremony+`"` || string(fields["response"]) != string(assertion) || r.Header.Get("Idempotency-Key") != "" {
						t.Error("discoverable completion changed original assertion or command")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-session", Value: "synthetic-session", Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteStrictMode})
					w.Header().Set("X-CSRF-Token", "synthetic-native-csrf")
					w.Header().Set("Location", "https://foreign.invalid/never")
					w.WriteHeader(status)
					io.WriteString(w, "unaltered-native-result")
				default:
					t.Error("discoverable login selected another route")
				}
			}))
			t.Cleanup(server.Close)
			req := discoverableLoginTestRequest(t, server)
			originalTransport, originalJar := req.Client.Transport, req.Client.Jar
			logical, _ := url.Parse(req.ReferenceOrigin)
			originalJar.SetCookies(logical, []*http.Cookie{{Name: "__Host-session", Value: "synthetic-logical-session", Secure: true, Path: "/"}})
			req.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("followed native redirect"); return nil }
			var assertions int
			req.Assert = func(ctx context.Context, options PasskeyLoginOptions) (json.RawMessage, error) {
				assertions++
				borrowed = options.Options
				deadline, bounded := ctx.Deadline()
				if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || options.ReferenceOrigin != req.ReferenceOrigin || options.RelyingPartyID != "identity.example" || options.Challenge != "b3JpZ2luYWwtY2hhbGxlbmdl" || string(options.Options) != discoverableLoginTestOptions {
					t.Error("discoverable authenticator did not receive original options and shared budget")
				}
				return assertion, nil
			}
			response, err := IdentitytestPasskeyDiscoverableLogin(t, t.Context(), req)
			if err != nil || response == nil {
				t.Fatal("finite native discoverable dialog failed")
			}
			defer response.Body.Close()
			wire, err := io.ReadAll(response.Body)
			if err != nil || string(wire) != "unaltered-native-result" || response.StatusCode != status || response.Header.Get("X-CSRF-Token") != "synthetic-native-csrf" || response.Request.URL.String() != server.URL+"/v1/passkey/signin-verify" || response.Request.Host != "identity.example" || response.Request.GetBody != nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("discoverable login consumed, reclassified or reconstructed native completion")
			}
			if strings.Join(paths, ",") != "/v1/session/preauth-issue,/v1/passkey/signin-options,/v1/passkey/signin-verify" || assertions != 1 || req.Client.Transport != originalTransport || req.Client.Jar != originalJar || req.Client.Timeout != 0 {
				t.Fatal("discoverable login retried or replaced browser custody")
			}
			if strings.Trim(string(borrowed), "\x00") != "" || string(assertion) != `{"fixture":"original-discoverable-assertion"}` {
				t.Fatal("discoverable login retained borrowed options or cleared caller assertion")
			}
			physical, _ := url.Parse(server.URL)
			if len(originalJar.Cookies(physical)) != 3 || len(originalJar.Cookies(logical)) != 1 || originalJar.Cookies(logical)[0].Value != "synthetic-logical-session" {
				t.Fatal("discoverable login lost physical cookie custody or altered the logical partition")
			}
			cookies := response.Cookies()
			if len(cookies) != 1 || cookies[0].Name != "__Host-session" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].MaxAge != 0 || !cookies[0].Expires.IsZero() {
				t.Fatal("discoverable login changed native ordinary browser session policy")
			}
		})
	}
}

func TestIdentitytestPasskeyDiscoverableLoginEarlierRefusalStopsDialog(t *testing.T) {
	for _, test := range []struct {
		name, stage, wire string
		status            int
	}{
		{"preauth denial", "preauth", `{"error":"synthetic-private-refusal"}`, 403},
		{"preauth redirect", "preauth", passkeyLoginTestPreauth, 307},
		{"invalid preauth", "preauth", `{}`, 200},
		{"options denial", "options", `{"error":"synthetic-private-refusal"}`, 403},
		{"options redirect", "options", passkeyLoginOptionsEnvelope(discoverableLoginTestOptions), 307},
		{"options replay", "options", strings.Replace(passkeyLoginOptionsEnvelope(discoverableLoginTestOptions), `"replayed":false`, `"replayed":true`, 1), 200},
		{"unknown commit", "options", strings.Replace(passkeyLoginOptionsEnvelope(discoverableLoginTestOptions), "committed", "unknown", 1), 200},
		{"invalid command", "options", strings.Replace(passkeyLoginOptionsEnvelope(discoverableLoginTestOptions), passkeyLoginTestCeremony, "invalid", 1), 200},
		{"wrong RP", "options", passkeyLoginOptionsEnvelope(strings.Replace(discoverableLoginTestOptions, "identity.example", "foreign.invalid", 1)), 200},
		{"missing challenge", "options", passkeyLoginOptionsEnvelope(`{"publicKey":{"rpId":"identity.example"}}`), 200},
		{"invalid challenge", "options", passkeyLoginOptionsEnvelope(strings.Replace(discoverableLoginTestOptions, "b3JpZ2luYWwtY2hhbGxlbmdl", "not+base64", 1)), 200},
		{"oversized options", "options", passkeyLoginOptionsEnvelope(`{"publicKey":{"challenge":"eA","rpId":"identity.example"},"padding":"` + strings.Repeat("x", 262144) + `"}`), 200},
		{"trailing JSON", "options", passkeyLoginOptionsEnvelope(discoverableLoginTestOptions) + `{}`, 200},
		{"unexpected cookie", "options", passkeyLoginOptionsEnvelope(discoverableLoginTestOptions), 200},
		{"unexpected csrf", "options", passkeyLoginOptionsEnvelope(discoverableLoginTestOptions), 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls int
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				io.Copy(io.Discard, r.Body)
				if test.stage == "options" && r.URL.Path == "/v1/session/preauth-issue" {
					passkeyLoginIssueTestFlow(w)
					return
				}
				if test.name == "unexpected cookie" {
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-refused-flow", Secure: true, Path: "/"})
				}
				if test.name == "unexpected csrf" {
					w.Header().Set("X-CSRF-Token", "synthetic-refused-csrf")
				}
				w.Header().Set("Location", "https://foreign.invalid/never")
				w.WriteHeader(test.status)
				io.WriteString(w, test.wire)
			}))
			t.Cleanup(server.Close)
			req := discoverableLoginTestRequest(t, server)
			req.Assert = func(context.Context, PasskeyLoginOptions) (json.RawMessage, error) {
				t.Error("refused boundary reached authenticator")
				return nil, nil
			}
			response, err := IdentitytestPasskeyDiscoverableLogin(t, t.Context(), req)
			wantCalls := 1
			if test.stage == "options" {
				wantCalls = 2
			}
			if err == nil || response != nil || calls != wantCalls || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), "foreign.invalid") {
				t.Fatal("discoverable refusal did not stop with a secret-safe error")
			}
			physical, _ := url.Parse(server.URL)
			for _, cookie := range req.Client.Jar.Cookies(physical) {
				if cookie.Name == "__Host-identity_flow" && cookie.Value != "synthetic-original-flow" {
					t.Fatal("refused options replaced native flow custody")
				}
			}
		})
	}
}

func TestIdentitytestPasskeyDiscoverableLoginInvalidAssertionAndCallbackFailure(t *testing.T) {
	for _, wire := range []string{"", "null", "[]", `{} {}`, "{\"x\":\"\xff\"}", `{"x":"` + strings.Repeat("x", 262144) + `"}`, "callback-error", "cancel"} {
		t.Run(fmt.Sprint(len(wire))+wire[:min(len(wire), 12)], func(t *testing.T) {
			var calls int
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/v1/session/preauth-issue" {
					passkeyLoginIssueTestFlow(w)
					return
				}
				io.WriteString(w, passkeyLoginOptionsEnvelope(discoverableLoginTestOptions))
			}))
			t.Cleanup(server.Close)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := discoverableLoginTestRequest(t, server)
			req.Assert = func(context.Context, PasskeyLoginOptions) (json.RawMessage, error) {
				if wire == "callback-error" {
					return nil, errors.New("synthetic-private-authenticator")
				}
				if wire == "cancel" {
					cancel()
					return json.RawMessage(`{}`), nil
				}
				return json.RawMessage(wire), nil
			}
			response, err := IdentitytestPasskeyDiscoverableLogin(t, ctx, req)
			if response != nil || err == nil || calls != 2 || strings.Contains(err.Error(), "synthetic-private") {
				t.Fatal("invalid assertion reached native verify or leaked private details")
			}
			if wire == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatal("discoverable callback lost caller cancellation")
			}
		})
	}
}

func TestIdentitytestPasskeyDiscoverableLoginInvalidInputBeforeNetwork(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("invalid discoverable input reached network")
	}))
	t.Cleanup(server.Close)
	for _, change := range []func(*PasskeyDiscoverableLoginRequest){
		func(r *PasskeyDiscoverableLoginRequest) { r.Client = nil },
		func(r *PasskeyDiscoverableLoginRequest) { r.Client.Jar = nil },
		func(r *PasskeyDiscoverableLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		},
		func(r *PasskeyDiscoverableLoginRequest) { r.Origin = "https://foreign.invalid:8443" },
		func(r *PasskeyDiscoverableLoginRequest) { r.ReferenceOrigin = "https://identity.example/" },
		func(r *PasskeyDiscoverableLoginRequest) { r.OptionsKey = "bad key" },
		func(r *PasskeyDiscoverableLoginRequest) { r.CommandID = "invalid" },
		func(r *PasskeyDiscoverableLoginRequest) { r.Assert = nil },
	} {
		req := discoverableLoginTestRequest(t, server)
		change(&req)
		if response, err := IdentitytestPasskeyDiscoverableLogin(t, t.Context(), req); response != nil || err == nil {
			t.Fatal("invalid discoverable input accepted")
		}
	}
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		if response, err := IdentitytestPasskeyDiscoverableLogin(owner, context.Background(), PasskeyDiscoverableLoginRequest{}); response != nil || err == nil {
			t.Fatal("absent test owner accepted")
		}
	}
	if response, err := IdentitytestPasskeyDiscoverableLogin(t, nil, PasskeyDiscoverableLoginRequest{}); response != nil || err == nil {
		t.Fatal("absent context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestPasskeyDiscoverableLogin(t, ctx, PasskeyDiscoverableLoginRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context lost its cause")
	}
}

func TestIdentitytestPasskeyDiscoverableLoginRedaction(t *testing.T) {
	req := PasskeyDiscoverableLoginRequest{Origin: "synthetic-private-origin", OptionsKey: "synthetic-private-key", CommandID: "synthetic-private-command"}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(format, req), "synthetic-private") {
			t.Fatal("discoverable request formatting exposed custody")
		}
	}
	if wire, err := json.Marshal(req); err == nil || len(wire) != 0 {
		t.Fatal("discoverable request serialized custody")
	}
	if wire, err := req.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("discoverable request serialized textual custody")
	}
}

func TestIdentitytestPasskeyDiscoverableLoginResponseCleanup(t *testing.T) {
	var response *http.Response
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		switch r.URL.Path {
		case "/v1/session/preauth-issue":
			passkeyLoginIssueTestFlow(w)
		case "/v1/passkey/signin-options":
			io.WriteString(w, passkeyLoginOptionsEnvelope(discoverableLoginTestOptions))
		default:
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	}))
	t.Cleanup(server.Close)
	t.Run("unread native response lifetime", func(t *testing.T) {
		var err error
		response, err = IdentitytestPasskeyDiscoverableLogin(t, t.Context(), discoverableLoginTestRequest(t, server))
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("discoverable response was prematurely cancelled")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel unread discoverable response")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close unread discoverable response")
	}
}

func discoverableLoginTestRequest(t *testing.T, server *httptest.Server) PasskeyDiscoverableLoginRequest {
	t.Helper()
	identified := passkeyLoginTestRequest(t, server)
	return PasskeyDiscoverableLoginRequest{Client: identified.Client, Origin: identified.Origin, ReferenceOrigin: identified.ReferenceOrigin, OptionsKey: identified.OptionsKey, CommandID: identified.CommandID, Assert: identified.Assert}
}
