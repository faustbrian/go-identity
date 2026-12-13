package identitytest

import (
	"context"
	"encoding/base64"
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
)

const (
	transferTestFlow    = "AQIDBAUGBwgJCgsMDQ4PEA"
	transferTestCommand = "AgIDBAUGBwgJCgsMDQ4PEA"
	transferTestProof   = "original-opaque.transfer-proof_not-a-client-security-engine"
)

func TestIdentitytestSessionTransferPreservesThreeRequestDialog(t *testing.T) {
	var calls atomic.Int32
	var input SessionTransferRequest
	flowCookie := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("t", 32)))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stage := calls.Add(1)
		assertSessionTransferTestWire(t, r, input, stage, flowCookie)
		switch stage {
		case 1:
			writeSessionTransferTestPreauth(w, flowCookie)
		case 2:
			writeSessionTransferTestGeneration(w)
		case 3:
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Native-Result", "original-consumption")
			_, _ = io.WriteString(w, `{"commitOutcome":"committed","token":"original-native-child"}`)
		default:
			t.Error("transfer made an additional request")
		}
	})
	source, target := httptest.NewTLSServer(handler), httptest.NewTLSServer(handler)
	t.Cleanup(source.Close)
	t.Cleanup(target.Close)
	input = sessionTransferTestRequest(t, source, target)
	sourceJar, targetJar := &auditExportTestJar{}, &auditExportTestJar{}
	input.Source.Client.Jar, input.Target.Client.Jar = sourceJar, targetJar
	input.Source.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("source redirect policy used"); return nil }
	input.Target.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("target redirect policy used"); return nil }
	response, err := IdentitytestSessionTransfer(t, t.Context(), input)
	if err != nil || response == nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("native transfer dialog failed over verified TLS")
	}
	wire, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || string(wire) != `{"commitOutcome":"committed","token":"original-native-child"}` || response.Header.Get("X-Native-Result") != "original-consumption" || calls.Load() != 3 || response.Request.GetBody != nil {
		t.Fatal("transfer changed the original native consumption response or request count")
	}
	if sourceJar.reads.Load() != 0 || sourceJar.writes.Load() != 0 || targetJar.reads.Load() != 0 || targetJar.writes.Load() != 0 || input.Source.Client.Jar != sourceJar || input.Target.Client.Jar != targetJar {
		t.Fatal("transfer consulted, changed or forwarded an ambient cookie jar")
	}
	if _, err := response.Request.Body.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("completed consume request retained readable proof bytes")
	}
	if strings.Contains(response.Request.URL.String(), transferTestProof) || strings.Contains(response.Request.URL.String(), flowCookie) {
		t.Fatal("transfer put credentials into a URL")
	}
}

func TestIdentitytestSessionTransferRejectsUnacknowledgedIntermediateResponse(t *testing.T) {
	for _, stage := range []int32{1, 2} {
		for _, scenario := range []string{"denied", "redirect", "unknown", "replay", "malformed", "unknown field", "duplicate", "cookie", "oversized"} {
			t.Run(fmt.Sprintf("%d/%s", stage, scenario), func(t *testing.T) {
				var calls atomic.Int32
				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					call := calls.Add(1)
					if call != stage {
						writeSessionTransferTestPreauth(w, sessionTransferTestFlowCookie())
						return
					}
					w.Header().Set("Cache-Control", "no-store")
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Location", "/must-not-follow")
					switch scenario {
					case "denied":
						w.WriteHeader(403)
						_, _ = io.WriteString(w, `{"commitOutcome":"none","error":"transfer_denied"}`)
					case "redirect":
						w.WriteHeader(307)
					case "unknown":
						w.WriteHeader(503)
						_, _ = io.WriteString(w, `{"commitOutcome":"unknown","error":"unavailable"}`)
					case "replay":
						_, _ = io.WriteString(w, `{"commitOutcome":"committed","commandID":"`+transferTestCommand+`"}`)
					case "malformed":
						_, _ = io.WriteString(w, `{`)
					case "unknown field":
						_, _ = io.WriteString(w, `{"commitOutcome":"committed","extra":true}`)
					case "duplicate":
						_, _ = io.WriteString(w, `{"commitOutcome":"committed","commitOutcome":"committed"}`)
					case "cookie":
						if stage == 1 {
							w.Header().Set("Set-Cookie", "__Host-identity=wrong; Path=/; Secure; HttpOnly")
							writeSessionTransferTestPreauth(w, sessionTransferTestFlowCookie())
						} else {
							w.Header().Set("Set-Cookie", "__Host-identity_flow=wrong; Path=/; Secure; HttpOnly")
							writeSessionTransferTestGeneration(w)
						}
					case "oversized":
						_, _ = io.WriteString(w, strings.Repeat(" ", 16385))
					}
				})
				source, target := httptest.NewTLSServer(handler), httptest.NewTLSServer(handler)
				t.Cleanup(source.Close)
				t.Cleanup(target.Close)
				response, err := IdentitytestSessionTransfer(t, t.Context(), sessionTransferTestRequest(t, source, target))
				if err == nil || response != nil || calls.Load() != stage {
					t.Fatal("unacknowledged intermediate response was retried, redirected or consumed")
				}
				if strings.Contains(err.Error(), source.URL) || strings.Contains(err.Error(), target.URL) || strings.Contains(err.Error(), transferTestProof) {
					t.Fatal("intermediate failure disclosed endpoint or credential custody")
				}
			})
		}
	}
}

func TestIdentitytestSessionTransferPreservesUnreadNativeConsumption(t *testing.T) {
	for _, status := range []int{200, 400, 403, 409, 429, 503, 302, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				switch calls.Add(1) {
				case 1:
					writeSessionTransferTestPreauth(w, sessionTransferTestFlowCookie())
				case 2:
					writeSessionTransferTestGeneration(w)
				case 3:
					w.Header().Set("Location", "/must-not-follow")
					w.Header().Set("Retry-After", "7")
					w.WriteHeader(status)
					w.(http.Flusher).Flush()
					select {
					case <-release:
						_, _ = io.WriteString(w, `{"commitOutcome":"none","error":"native-result"}`)
					case <-r.Context().Done():
					}
				default:
					t.Error("native result was retried or redirected")
				}
			})
			source, target := httptest.NewTLSServer(handler), httptest.NewTLSServer(handler)
			t.Cleanup(source.Close)
			t.Cleanup(target.Close)
			response, err := IdentitytestSessionTransfer(t, t.Context(), sessionTransferTestRequest(t, source, target))
			close(release)
			if err != nil || response == nil {
				t.Fatal("transfer read the pending consumption body before handoff")
			}
			wire, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(wire) != `{"commitOutcome":"none","error":"native-result"}` || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || len(response.Cookies()) != 0 || calls.Load() != 3 {
				t.Fatal("transfer changed native status, credential-free denial, metadata or request count")
			}
		})
	}
}

func TestIdentitytestSessionTransferRejectsInvalidInputsBeforeIO(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*SessionTransferRequest)
	}{
		{"same origin", func(r *SessionTransferRequest) { r.Target.Origin = r.Source.Origin }},
		{"same hostname different port", func(r *SessionTransferRequest) { r.Target.Origin = "https://source.example:444" }},
		{"missing key", func(r *SessionTransferRequest) { r.GenerateKey = "" }},
		{"same keys", func(r *SessionTransferRequest) { r.ConsumeKey = r.GenerateKey }},
		{"missing synchronizer", func(r *SessionTransferRequest) { r.CSRF = "" }},
		{"missing session", func(r *SessionTransferRequest) { r.Session = SessionFixture{} }},
		{"closed session", func(r *SessionTransferRequest) { r.Session.state.close() }},
		{"unverified target TLS", func(r *SessionTransferRequest) {
			r.Target.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 source", func(r *SessionTransferRequest) { r.Source.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true }},
		{"non-loopback target", func(r *SessionTransferRequest) { r.Target.Base = "https://real-service.example" }},
		{"origin path", func(r *SessionTransferRequest) { r.Source.Origin += "/private" }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(503) })
			source, target := httptest.NewTLSServer(handler), httptest.NewTLSServer(handler)
			t.Cleanup(source.Close)
			t.Cleanup(target.Close)
			input := sessionTransferTestRequest(t, source, target)
			scenario.change(&input)
			response, err := IdentitytestSessionTransfer(t, t.Context(), input)
			if err == nil || response != nil || calls.Load() != 0 {
				t.Fatal("invalid custody or endpoint inputs reached the network")
			}
		})
	}
}

func TestIdentitytestSessionTransferCancellationAndUncertainIO(t *testing.T) {
	for _, stage := range []int32{1, 2, 3} {
		for _, failure := range []string{"cancel", "disconnect"} {
			t.Run(fmt.Sprintf("%d/%s", stage, failure), func(t *testing.T) {
				var calls atomic.Int32
				started := make(chan struct{})
				handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					call := calls.Add(1)
					if call != stage {
						if call == 1 {
							writeSessionTransferTestPreauth(w, sessionTransferTestFlowCookie())
						} else {
							writeSessionTransferTestGeneration(w)
						}
						return
					}
					close(started)
					if failure == "disconnect" {
						connection, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error("could not interrupt fixture connection")
							return
						}
						_ = connection.Close()
						return
					}
					<-r.Context().Done()
				})
				source, target := httptest.NewTLSServer(handler), httptest.NewTLSServer(handler)
				t.Cleanup(source.Close)
				t.Cleanup(target.Close)
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				stopped := make(chan struct{})
				go func() {
					defer close(stopped)
					select {
					case <-started:
						if failure == "cancel" {
							cancel()
						}
					case <-ctx.Done():
					}
				}()
				response, err := IdentitytestSessionTransfer(t, ctx, sessionTransferTestRequest(t, source, target))
				<-stopped
				if err == nil || response != nil || calls.Load() != stage || failure == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal("uncertain or cancelled dialog was retried or lost cancellation")
				}
			})
		}
	}
}

func TestSessionTransferRequestRedactsCustody(t *testing.T) {
	input := SessionTransferRequest{CSRF: "private-proof", GenerateKey: "private-key", ConsumeKey: "private-target-key"}
	for _, text := range []string{fmt.Sprint(input), fmt.Sprintf("%+v", input), fmt.Sprintf("%#v", input)} {
		if text != "identitytest.SessionTransferRequest([REDACTED])" {
			t.Fatal("request formatting disclosed borrowed custody")
		}
	}
	if wire, err := json.Marshal(input); err == nil || len(wire) != 0 {
		t.Fatal("request allowed implicit JSON export")
	}
	if wire, err := input.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("request allowed implicit text export")
	}
	endpoint := SessionTransferEndpoint{Base: "private-base", Origin: "private-origin"}
	if text := fmt.Sprintf("%#v", endpoint); text != "identitytest.SessionTransferEndpoint([REDACTED])" {
		t.Fatal("endpoint formatting traversed borrowed client or route configuration")
	}
	if wire, err := json.Marshal(endpoint); err == nil || len(wire) != 0 {
		t.Fatal("endpoint allowed implicit client configuration export")
	}
	if wire, err := endpoint.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("endpoint allowed implicit text export")
	}
}

func TestIdentitytestSessionTransferReturnedBodyLifetime(t *testing.T) {
	for _, stage := range []string{"caller cancellation", "owner cleanup"} {
		t.Run(stage, func(t *testing.T) {
			var calls atomic.Int32
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				switch calls.Add(1) {
				case 1:
					writeSessionTransferTestPreauth(w, sessionTransferTestFlowCookie())
				case 2:
					writeSessionTransferTestGeneration(w)
				case 3:
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				}
			})
			source, target := httptest.NewTLSServer(handler), httptest.NewTLSServer(handler)
			t.Cleanup(source.Close)
			t.Cleanup(target.Close)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			input := sessionTransferTestRequest(t, source, target)
			if stage == "owner cleanup" {
				var response *http.Response
				t.Run("owner", func(t *testing.T) {
					var err error
					response, err = IdentitytestSessionTransfer(t, ctx, input)
					if err != nil {
						t.Fatal("transfer failed before owner cleanup")
					}
				})
				if response == nil {
					t.Fatal("owner did not receive the native response")
				}
				if _, err := response.Body.Read(make([]byte, 1)); err == nil {
					t.Fatal("owner cleanup left the response body open")
				}
				return
			}
			response, err := IdentitytestSessionTransfer(t, ctx, input)
			if err != nil {
				t.Fatal("transfer failed before caller cancellation")
			}
			cancel()
			_, err = io.ReadAll(response.Body)
			_ = response.Body.Close()
			if !errors.Is(err, context.Canceled) {
				t.Fatal("caller cancellation did not stop the native body")
			}
		})
	}
}

func sessionTransferTestRequest(t testing.TB, source, target *httptest.Server) SessionTransferRequest {
	t.Helper()
	base := cookieRefreshServerRequest(t, source)
	targetBase := cookieRefreshServerRequest(t, target)
	return SessionTransferRequest{
		Source:  SessionTransferEndpoint{Client: base.Client, Base: source.URL, Origin: "https://source.example"},
		Target:  SessionTransferEndpoint{Client: targetBase.Client, Base: target.URL, Origin: "https://target.example"},
		Session: base.Session, CSRF: base.CSRF, GenerateKey: "original-source-generation-key", ConsumeKey: "original-target-consumption-key",
	}
}

func sessionTransferTestFlowCookie() string {
	return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("t", 32)))
}

func writeSessionTransferTestPreauth(w http.ResponseWriter, cookie string) {
	expires := time.Now().UTC().Truncate(time.Second).Add(5 * time.Minute)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	http.SetCookie(w, &http.Cookie{Name: "__Host-identity_flow", Value: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 300, Expires: expires})
	_ = json.NewEncoder(w).Encode(map[string]any{"issued": true, "commandID": transferTestCommand, "flowID": transferTestFlow, "issuedAt": expires.Add(-5 * time.Minute), "expiresAt": expires, "commitOutcome": "committed"})
}

func writeSessionTransferTestGeneration(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"commitOutcome": "committed", "commandID": transferTestCommand, "proof": transferTestProof, "expiresAt": time.Now().UTC().Add(2 * time.Minute)})
}

func assertSessionTransferTestWire(t *testing.T, r *http.Request, input SessionTransferRequest, stage int32, flowCookie string) {
	t.Helper()
	var expected map[string]string
	var path, host, origin, key, csrf, cookieName, cookieValue string
	switch stage {
	case 1:
		path, host, origin = "/v1/session/preauth-issue", "target.example", input.Target.Origin
		expected = map[string]string{"method": "transfer-target"}
	case 2:
		path, host, origin, key, csrf, cookieName, cookieValue = "/v1/session/transfer-generate", "source.example", input.Source.Origin, input.GenerateKey, input.CSRF, "__Host-identity", cookieRefreshTestOriginal
		expected = map[string]string{"flowID": transferTestFlow}
	case 3:
		path, host, origin, key, cookieName, cookieValue = "/v1/session/transfer-consume", "target.example", input.Target.Origin, input.ConsumeKey, "__Host-identity_flow", flowCookie
		expected = map[string]string{"flowID": transferTestFlow, "proof": transferTestProof}
	default:
		t.Error("unexpected dialog request")
		return
	}
	if r.ProtoMajor != 1 || r.Method != "POST" || r.URL.Path != path || r.URL.RawQuery != "" || r.Host != host || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength <= 0 {
		t.Error("transfer changed exact verified socket/effective authority POST")
	}
	if r.Header.Get("Origin") != origin || r.Header.Get("Idempotency-Key") != key || r.Header.Get("X-CSRF-Token") != csrf || r.Header.Get("Authorization") != "" || r.Header.Get("Content-Type") != "application/json" {
		t.Error("transfer changed source/target authority, native key or synchronizer separation")
	}
	if cookies := r.Cookies(); stage == 1 && len(cookies) != 0 || stage != 1 && (len(cookies) != 1 || cookies[0].Name != cookieName || cookies[0].Value != cookieValue) {
		t.Error("transfer forwarded the wrong origin's cookies")
	}
	var fields map[string]string
	if json.NewDecoder(r.Body).Decode(&fields) != nil || len(fields) != len(expected) {
		t.Error("transfer changed native request fields")
		return
	}
	for name, value := range expected {
		if fields[name] != value {
			t.Error("transfer changed exact original flow/proof value")
		}
	}
}
