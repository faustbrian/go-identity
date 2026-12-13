package identitytest

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	passkeyLoginTestFlow     = "AAAAAAAAAAAAAAAAAAAAAQ"
	passkeyLoginTestCeremony = "AAAAAAAAAAAAAAAAAAAAAg"
	passkeyLoginTestCommand  = "AAAAAAAAAAAAAAAAAAAAAw"
	passkeyLoginTestOptions  = `{"publicKey":{"challenge":"b3JpZ2luYWwtY2hhbGxlbmdl","rpId":"identity.example","allowCredentials":[{"type":"public-key","id":"Zml4dHVyZQ"}],"userVerification":"required"}}`
	passkeyLoginTestPreauth  = `{"issued":true,"flowID":"` + passkeyLoginTestFlow + `","commitOutcome":"committed"}`
)

func TestIdentitytestPasskeyLoginOriginalIdentifiedDialog(t *testing.T) {
	for _, status := range []int{200, 400, 403, 409, 429, 503, 302, 307} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			var assertions int
			var borrowedOptions json.RawMessage
			callerAssertion := json.RawMessage(`{"fixture":"original-assertion"}`)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodPost || r.Host != "identity.example" || r.Header.Get("Origin") != "https://identity.example" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" || r.Header.Get("X-CSRF-Token") != "" || r.URL.RawQuery != "" {
					t.Error("passkey login changed the original native envelope")
				}
				var fields map[string]json.RawMessage
				if json.NewDecoder(r.Body).Decode(&fields) != nil {
					t.Error("missing native request body")
				}
				if r.URL.Path == "/v1/session/preauth-issue" {
					if len(fields) != 2 || string(fields["method"]) != `"passkey"` || string(fields["remember"]) != "false" || r.Header.Get("Idempotency-Key") != "" || len(r.Cookies()) != 0 {
						t.Error("preauth did not select only native browser passkey signin")
					}
					passkeyLoginIssueTestFlow(w)
					return
				}
				assertPasskeyLoginTestBrowser(t, r)
				if string(fields["mode"]) != `"identified"` || string(fields["flowID"]) != `"`+passkeyLoginTestFlow+`"` || string(fields["identifier"]) != `"registered@example.invalid"` {
					t.Error("signin replaced original identified flow")
				}
				switch r.URL.Path {
				case "/v1/passkey/signin-options":
					if len(fields) != 3 || r.Header.Get("Idempotency-Key") != "original-options-key" {
						t.Error("options changed caller's key or added authority")
					}
					io.WriteString(w, passkeyLoginOptionsEnvelope(passkeyLoginTestOptions))
				case "/v1/passkey/signin-verify":
					if len(fields) != 6 || string(fields["commandID"]) != `"`+passkeyLoginTestCommand+`"` || string(fields["ceremonyID"]) != `"`+passkeyLoginTestCeremony+`"` || string(fields["response"]) != `{"fixture":"original-assertion"}` || r.Header.Get("Idempotency-Key") != "" {
						t.Error("completion replaced caller assertion or original native command")
					}
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-session", Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteLaxMode})
					http.SetCookie(w, &http.Cookie{Name: "fixture-unrelated", Value: "synthetic-not-for-listener", Domain: "unrelated.invalid", Secure: true, Path: "/"})
					w.Header().Set("X-CSRF-Token", "synthetic-native-csrf")
					w.Header().Set("Location", "https://foreign.invalid/never")
					w.WriteHeader(status)
					io.WriteString(w, "unaltered-native-result")
				default:
					t.Error("signin selected an alternate route")
				}
			}))
			t.Cleanup(server.Close)
			req := passkeyLoginTestRequest(t, server)
			originalTransport, originalJar := req.Client.Transport, req.Client.Jar
			logical, _ := url.Parse(req.ReferenceOrigin)
			for _, name := range []string{"__Host-identity_flow", "__Host-identity_device", "__Host-identity"} {
				originalJar.SetCookies(logical, []*http.Cookie{{Name: name, Value: "synthetic-logical-partition", Secure: true, HttpOnly: true, Path: "/"}})
			}
			req.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("caller redirect policy invoked"); return nil }
			req.Assert = func(ctx context.Context, got PasskeyLoginOptions) (json.RawMessage, error) {
				assertions++
				borrowedOptions = got.Options
				deadline, bounded := ctx.Deadline()
				if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second || got.ReferenceOrigin != req.ReferenceOrigin || got.RelyingPartyID != "identity.example" || got.Challenge != "b3JpZ2luYWwtY2hhbGxlbmdl" || string(got.Options) != passkeyLoginTestOptions {
					t.Error("authenticator did not receive exact original options, RP or shared budget")
				}
				return callerAssertion, nil
			}
			response, err := IdentitytestPasskeyLogin(t, t.Context(), req)
			if err != nil || response == nil {
				t.Fatal("finite native passkey dialog failed")
			}
			defer response.Body.Close()
			wire, err := io.ReadAll(response.Body)
			if err != nil || string(wire) != "unaltered-native-result" || response.StatusCode != status || response.Header.Get("X-CSRF-Token") != "synthetic-native-csrf" || response.Request.URL.String() != server.URL+"/v1/passkey/signin-verify" || response.Request.Host != "identity.example" || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
				t.Fatal("signin consumed, reclassified or reconstructed original final response")
			}
			if calls.Load() != 3 || assertions != 1 || req.Client.Transport != originalTransport || req.Client.Jar != originalJar || req.Client.Timeout != 0 {
				t.Fatal("signin retried or replaced browser custody")
			}
			if strings.Trim(string(borrowedOptions), "\x00") != "" || string(callerAssertion) != `{"fixture":"original-assertion"}` {
				t.Fatal("signin retained borrowed options or cleared the caller's assertion")
			}
			physical, _ := url.Parse(server.URL)
			if len(originalJar.Cookies(physical)) != 3 {
				t.Fatal("original browser jar lost native cookie custody")
			}
			logicalCookies := originalJar.Cookies(logical)
			if len(logicalCookies) != 3 {
				t.Fatal("physical signin changed the logical-origin jar partition")
			}
			for _, cookie := range logicalCookies {
				if cookie.Value != "synthetic-logical-partition" {
					t.Fatal("physical native cookie crossed into logical-origin custody")
				}
			}
			cookies := response.Cookies()
			if len(cookies) != 2 || cookies[0].Name != "__Host-identity" || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].Domain != "" || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].MaxAge != 0 || !cookies[0].Expires.IsZero() {
				t.Fatal("signin changed the original native browser session policy")
			}
		})
	}
}

func TestIdentitytestPasskeyLoginEarlierRefusalStopsDialog(t *testing.T) {
	for _, test := range []struct {
		name, stage, wire string
		status            int
	}{
		{"preauth denial", "preauth", `{"error":"synthetic-private-refusal"}`, 403},
		{"preauth redirect", "preauth", passkeyLoginTestPreauth, 307},
		{"uncommitted flow", "preauth", strings.Replace(passkeyLoginTestPreauth, "committed", "unknown", 1), 200},
		{"invalid flow", "preauth", strings.Replace(passkeyLoginTestPreauth, passkeyLoginTestFlow, "invalid", 1), 200},
		{"oversized preauth", "preauth", strings.Repeat(" ", 16385), 200},
		{"options denial", "options", `{"error":"synthetic-private-refusal"}`, 403},
		{"options redirect", "options", passkeyLoginOptionsEnvelope(passkeyLoginTestOptions), 307},
		{"options cookie", "options", passkeyLoginOptionsEnvelope(passkeyLoginTestOptions), 200},
		{"options replay", "options", strings.Replace(passkeyLoginOptionsEnvelope(passkeyLoginTestOptions), `"replayed":false`, `"replayed":true`, 1), 200},
		{"uncommitted options", "options", strings.Replace(passkeyLoginOptionsEnvelope(passkeyLoginTestOptions), "committed", "unknown", 1), 200},
		{"invalid ceremony", "options", strings.Replace(passkeyLoginOptionsEnvelope(passkeyLoginTestOptions), passkeyLoginTestCeremony, "invalid", 1), 200},
		{"wrong RP", "options", passkeyLoginOptionsEnvelope(strings.Replace(passkeyLoginTestOptions, "identity.example", "foreign.invalid", 1)), 200},
		{"missing challenge", "options", passkeyLoginOptionsEnvelope(`{"publicKey":{"rpId":"identity.example"}}`), 200},
		{"oversized options", "options", passkeyLoginOptionsEnvelope(`{"publicKey":{"challenge":"x","rpId":"identity.example"},"padding":"` + strings.Repeat("x", 262144) + `"}`), 200},
		{"trailing options JSON", "options", passkeyLoginOptionsEnvelope(passkeyLoginTestOptions) + `{}`, 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				io.Copy(io.Discard, r.Body)
				if test.stage == "options" && r.URL.Path == "/v1/session/preauth-issue" {
					passkeyLoginIssueTestFlow(w)
					return
				}
				w.Header().Set("Location", "https://foreign.invalid/never")
				if test.stage == "preauth" || test.name == "options cookie" {
					http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-refused-cookie", Secure: true, HttpOnly: true, Path: "/"})
				}
				w.WriteHeader(test.status)
				io.WriteString(w, test.wire)
			}))
			t.Cleanup(server.Close)
			req := passkeyLoginTestRequest(t, server)
			req.Assert = func(context.Context, PasskeyLoginOptions) (json.RawMessage, error) {
				t.Error("refused boundary reached authenticator")
				return nil, nil
			}
			response, err := IdentitytestPasskeyLogin(t, t.Context(), req)
			wantCalls := int32(1)
			if test.stage == "options" {
				wantCalls = 2
			}
			if err == nil || response != nil || calls.Load() != wantCalls || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), "foreign.invalid") {
				t.Fatal("earlier refusal did not stop with a secret-safe error")
			}
			physical, _ := url.Parse(server.URL)
			cookies := req.Client.Jar.Cookies(physical)
			wantCookies := 0
			if test.stage == "options" {
				wantCookies = 2
			}
			if len(cookies) != wantCookies {
				t.Fatal("earlier refusal adopted response cookies")
			}
			for _, cookie := range cookies {
				if cookie.Name == "__Host-identity_flow" && cookie.Value != "synthetic-original-flow" {
					t.Fatal("rejected options replaced original preauth custody")
				}
			}
		})
	}
}

func TestIdentitytestPasskeyLoginInvalidAssertionStopsBeforeVerify(t *testing.T) {
	for _, wire := range []string{"", "null", "[]", `{} {}`, "{\"x\":\"\xff\"}", `{"x":"` + strings.Repeat("x", 262144) + `"}`} {
		t.Run(fmt.Sprint(len(wire)), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/v1/session/preauth-issue" {
					passkeyLoginIssueTestFlow(w)
					return
				}
				io.WriteString(w, passkeyLoginOptionsEnvelope(passkeyLoginTestOptions))
			}))
			t.Cleanup(server.Close)
			req := passkeyLoginTestRequest(t, server)
			req.Assert = func(context.Context, PasskeyLoginOptions) (json.RawMessage, error) { return json.RawMessage(wire), nil }
			response, err := IdentitytestPasskeyLogin(t, t.Context(), req)
			if response != nil || err == nil || calls.Load() != 2 {
				t.Fatal("invalid assertion reached final signin")
			}
		})
	}
}

func TestIdentitytestPasskeyLoginInvalidInputsBeforeNetwork(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	t.Cleanup(server.Close)
	for _, change := range []func(*PasskeyLoginRequest){
		func(r *PasskeyLoginRequest) { r.Client = nil },
		func(r *PasskeyLoginRequest) { r.Client.Jar = nil },
		func(r *PasskeyLoginRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		},
		func(r *PasskeyLoginRequest) { r.Origin = "https://foreign.invalid:8443" },
		func(r *PasskeyLoginRequest) { r.ReferenceOrigin = "https://identity.example/" },
		func(r *PasskeyLoginRequest) { r.Identifier = "" },
		func(r *PasskeyLoginRequest) { r.Identifier = "with whitespace" },
		func(r *PasskeyLoginRequest) { r.Identifier = strings.Repeat("x", 321) },
		func(r *PasskeyLoginRequest) { r.OptionsKey = "bad key" },
		func(r *PasskeyLoginRequest) { r.CommandID = "invalid" },
		func(r *PasskeyLoginRequest) { r.Assert = nil },
	} {
		req := passkeyLoginTestRequest(t, server)
		change(&req)
		response, err := IdentitytestPasskeyLogin(t, t.Context(), req)
		if response != nil || err == nil {
			t.Fatal("invalid input accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid boundary made a network request")
	}
}

func TestIdentitytestPasskeyLoginCallbackFailureAndCancellation(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelled), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/v1/session/preauth-issue" {
					passkeyLoginIssueTestFlow(w)
					return
				}
				io.WriteString(w, passkeyLoginOptionsEnvelope(passkeyLoginTestOptions))
			}))
			t.Cleanup(server.Close)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := passkeyLoginTestRequest(t, server)
			req.Assert = func(context.Context, PasskeyLoginOptions) (json.RawMessage, error) {
				if cancelled {
					cancel()
					return json.RawMessage(`{}`), nil
				}
				return nil, errors.New("synthetic-private-authenticator-material")
			}
			response, err := IdentitytestPasskeyLogin(t, ctx, req)
			if response != nil || err == nil || calls.Load() != 2 || strings.Contains(err.Error(), "synthetic-private") || cancelled && !errors.Is(err, context.Canceled) {
				t.Fatal("callback failure reached verify or disclosed private details")
			}
		})
	}
}

func TestIdentitytestPasskeyLoginCustodyRedaction(t *testing.T) {
	for _, input := range []any{
		PasskeyLoginRequest{Identifier: "synthetic-private", OptionsKey: "synthetic-private", CommandID: "synthetic-private"},
		PasskeyLoginOptions{ReferenceOrigin: "synthetic-private", RelyingPartyID: "synthetic-private", Challenge: "synthetic-private", Options: json.RawMessage(`{"private":"synthetic-private"}`)},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
			if strings.Contains(fmt.Sprintf(verb, input), "synthetic-private") {
				t.Fatal("diagnostics disclosed private custody")
			}
		}
		if _, err := json.Marshal(input); err == nil {
			t.Fatal("implicit custody serialization accepted")
		}
		if _, err := input.(interface{ MarshalText() ([]byte, error) }).MarshalText(); err == nil {
			t.Fatal("implicit textual custody serialization accepted")
		}
	}
}

func TestIdentitytestPasskeyLoginPOSTReturnsExactUnreadResponseWithoutReplay(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("private transport fixture escaped to network")
	}))
	t.Cleanup(server.Close)
	req := passkeyLoginTestRequest(t, server)
	route, transport, err := validatePasskeyLogin(req)
	if err != nil {
		t.Fatal("valid local fixture rejected")
	}
	ctx, cancel, client := newLoginClient(t, t.Context(), req.Client, transport)
	defer cancel()
	client.Jar = nil
	for _, path := range []string{"/v1/session/preauth-issue", "/v1/passkey/signin-options", "/v1/passkey/signin-verify"} {
		var calls int
		body := &passkeyLoginTestBody{Reader: strings.NewReader("unread-native-denial")}
		var native *http.Response
		// Only this already-validated private seam accepts a synthetic transport;
		// the public driver retains its verified physical loopback requirement.
		client.Transport = passkeyLoginTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.GetBody != nil || r.URL.String() != server.URL+path || r.Host != "identity.example" || r.Header.Get("Origin") != req.ReferenceOrigin {
				t.Error("POST was replayable or changed the selected authority")
			}
			_ = r.Body.Close()
			native = &http.Response{StatusCode: 503, Header: http.Header{"X-Csrf-Token": {"synthetic-native"}}, Body: body, Request: r}
			return native, nil
		})
		response, err := passkeyLoginPOST(ctx, client, req.Client.Jar, route, path, []byte(`{}`), "original-options-key")
		if err != nil || response != native || body.reads != 0 || body.closes != 0 || calls != 1 {
			t.Fatal("POST replaced, consumed or retried its exact response")
		}
		_ = response.Body.Close()
	}
	client.Transport = passkeyLoginTestTransport(func(r *http.Request) (*http.Response, error) {
		_ = r.Body.Close()
		return nil, errors.New("synthetic-private-transport-details")
	})
	response, err := passkeyLoginPOST(ctx, client, req.Client.Jar, route, "/v1/passkey/signin-verify", []byte(`{}`), "")
	if response != nil || err == nil || strings.Contains(err.Error(), "synthetic-private") || strings.Contains(err.Error(), server.URL) {
		t.Fatal("transport failure leaked private custody")
	}
}

func TestIdentitytestPasskeyLoginOwnerCancellationAndResponseCleanup(t *testing.T) {
	var absent *testing.T
	for _, owner := range []testing.TB{nil, absent} {
		if response, err := IdentitytestPasskeyLogin(owner, context.Background(), PasskeyLoginRequest{}); response != nil || err == nil {
			t.Fatal("absent test owner accepted")
		}
	}
	if response, err := IdentitytestPasskeyLogin(t, nil, PasskeyLoginRequest{}); response != nil || err == nil {
		t.Fatal("absent context accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestPasskeyLogin(t, ctx, PasskeyLoginRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled context lost its cause")
	}
	var response *http.Response
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		switch r.URL.Path {
		case "/v1/session/preauth-issue":
			passkeyLoginIssueTestFlow(w)
		case "/v1/passkey/signin-options":
			io.WriteString(w, passkeyLoginOptionsEnvelope(passkeyLoginTestOptions))
		default:
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}
	}))
	t.Cleanup(server.Close)
	t.Run("unread native response lifetime", func(t *testing.T) {
		req := passkeyLoginTestRequest(t, server)
		var err error
		response, err = IdentitytestPasskeyLogin(t, t.Context(), req)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("successful HTTP response was prematurely cancelled")
		}
	})
	if response == nil {
		t.Fatal("response lifetime fixture did not complete")
	}
	if response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel unread response lifetime")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close unread native response")
	}
}

type passkeyLoginTestTransport func(*http.Request) (*http.Response, error)

func (f passkeyLoginTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type passkeyLoginTestBody struct {
	*strings.Reader
	reads, closes int
}

func (b *passkeyLoginTestBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *passkeyLoginTestBody) Close() error               { b.closes++; return nil }

func passkeyLoginTestRequest(t *testing.T, server *httptest.Server) PasskeyLoginRequest {
	t.Helper()
	client := *server.Client()
	transport := &http.Transport{TLSClientConfig: client.Transport.(*http.Transport).TLSClientConfig.Clone()}
	transport.TLSClientConfig.InsecureSkipVerify = false
	transport.TLSClientConfig.RootCAs = x509.NewCertPool()
	transport.TLSClientConfig.RootCAs.AddCert(server.Certificate())
	client.Transport = transport
	t.Cleanup(transport.CloseIdleConnections)
	client.Jar, _ = cookiejar.New(nil)
	return PasskeyLoginRequest{Client: &client, Origin: server.URL, ReferenceOrigin: "https://identity.example", Identifier: "registered@example.invalid", OptionsKey: "original-options-key", CommandID: passkeyLoginTestCommand, Assert: func(context.Context, PasskeyLoginOptions) (json.RawMessage, error) { return json.RawMessage(`{}`), nil }}
}

func passkeyLoginIssueTestFlow(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: "synthetic-original-flow", Path: "/", Secure: true, HttpOnly: true})
	http.SetCookie(w, &http.Cookie{Name: "__Host-identity_device", Value: "synthetic-original-device", Path: "/", Secure: true, HttpOnly: true})
	io.WriteString(w, passkeyLoginTestPreauth)
}

func passkeyLoginOptionsEnvelope(options string) string {
	return `{"commandID":"` + passkeyLoginTestCeremony + `","commitOutcome":"committed","replayed":false,"options":` + options + `}`
}

func assertPasskeyLoginTestBrowser(t *testing.T, r *http.Request) {
	t.Helper()
	flow, flowErr := r.Cookie("__Host-identity_flow")
	device, deviceErr := r.Cookie("__Host-identity_device")
	if flowErr != nil || deviceErr != nil || flow.Value != "synthetic-original-flow" || device.Value != "synthetic-original-device" || len(r.Cookies()) != 2 {
		t.Error("signin did not keep original preauth browser custody")
	}
}
