package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

const privacyDownloadTestCapability = "opaque-original-capability.not-a-client-proof"

func TestIdentitytestPrivacyExportDownloadExactOriginalDialog(t *testing.T) {
	var calls atomic.Int32
	var input PrivacyExportDownloadRequest
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		call := calls.Add(1)
		assertPrivacyDownloadTestWire(t, r, input, call == 1)
		if call == 1 {
			writePrivacyDownloadTestIssue(w, input.ExpectedVersion)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Digest", "native-original-whole-document-digest")
		w.Header().Set("Content-Length", "17")
		_, _ = io.WriteString(w, `{"native":"body"}`)
	}))
	t.Cleanup(server.Close)
	input = privacyDownloadTestRequest(t, server)
	ambient := &auditExportTestJar{}
	input.Client.Jar = ambient
	input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("borrowed redirect policy used"); return nil }
	transport := input.Client.Transport
	response, err := IdentitytestPrivacyExportDownload(t, t.Context(), input)
	if err != nil || response == nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
		t.Fatal("original download dialog failed over verified TLS")
	}
	wire, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || string(wire) != `{"native":"body"}` || response.ContentLength != 17 || response.Header.Get("Content-Digest") != "native-original-whole-document-digest" || response.Request.GetBody != nil {
		t.Fatal("download changed native response bytes, metadata or request replay ownership")
	}
	if calls.Load() != 2 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || input.Client.Transport != transport || input.Client.Jar != ambient || input.Client.Timeout != 0 {
		t.Fatal("dialog changed borrowed client custody or performed extra requests")
	}
	if _, err := response.Request.Body.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("spent capability request body remains readable after handoff")
	}
}

func TestIdentitytestPrivacyExportDownloadRejectsUnacknowledgedIssuance(t *testing.T) {
	valid := `{"capability":"` + privacyDownloadTestCapability + `","expiresAt":"2035-01-01T00:00:00Z","version":7}`
	for _, scenario := range []struct {
		name, body string
		status     int
		header     string
	}{
		{"denied", valid, 403, ""},
		{"unknown commit", `{"error":"unknown_commit"}`, 503, ""},
		{"redirect", valid, 307, ""},
		{"error in successful response", `{"error":"unknown_commit"}`, 200, ""},
		{"malformed", `{`, 200, ""},
		{"missing field", `{"capability":"opaque","version":7}`, 200, ""},
		{"unknown field", strings.TrimSuffix(valid, "}") + `,"extra":true}`, 200, ""},
		{"duplicate field", strings.TrimSuffix(valid, "}") + `,"version":7}`, 200, ""},
		{"wrong case", strings.Replace(valid, "capability", "Capability", 1), 200, ""},
		{"wrong version", strings.Replace(valid, `"version":7`, `"version":8`, 1), 200, ""},
		{"zero expiry", strings.Replace(valid, "2035-01-01T00:00:00Z", "0001-01-01T00:00:00Z", 1), 200, ""},
		{"invalid expiry", strings.Replace(valid, "2035-01-01T00:00:00Z", "not-time", 1), 200, ""},
		{"empty capability", strings.Replace(valid, privacyDownloadTestCapability, "", 1), 200, ""},
		{"oversized capability", strings.Replace(valid, privacyDownloadTestCapability, strings.Repeat("x", 8193), 1), 200, ""},
		{"oversized body", valid + strings.Repeat(" ", 16384), 200, ""},
		{"trailing document", valid + valid, 200, ""},
		{"changed cookie", valid, 200, "Set-Cookie"},
		{"missing no-store", valid, 200, "Cache-Control"},
		{"wrong content type", valid, 200, "Content-Type"},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Location", "/must-not-follow")
				if scenario.header == "Set-Cookie" {
					w.Header().Set("Set-Cookie", "__Host-identity=changed; Path=/; Secure; HttpOnly")
				} else if scenario.header != "" {
					w.Header().Del(scenario.header)
				}
				w.WriteHeader(scenario.status)
				_, _ = io.WriteString(w, scenario.body)
			}))
			t.Cleanup(server.Close)
			response, err := IdentitytestPrivacyExportDownload(t, t.Context(), privacyDownloadTestRequest(t, server))
			if err == nil || response != nil || calls.Load() != 1 {
				t.Fatal("unacknowledged issuance was returned, retried, redirected or spent")
			}
			if strings.Contains(err.Error(), privacyDownloadTestCapability) || strings.Contains(err.Error(), scenario.body) {
				t.Fatal("issuance failure disclosed private response material")
			}
		})
	}
}

func TestIdentitytestPrivacyExportDownloadPreservesUnreadNativeDownload(t *testing.T) {
	for _, status := range []int{200, 403, 409, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if calls.Add(1) == 1 {
					writePrivacyDownloadTestIssue(w, 7)
					return
				}
				w.Header().Set("Location", "/must-not-follow")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("Content-Digest", "native-digest")
				w.Header().Set("Set-Cookie", "__Host-identity=not-adopted; Path=/; Secure; HttpOnly")
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, "native-raw-download-result")
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			input := privacyDownloadTestRequest(t, server)
			ambient := &auditExportTestJar{}
			input.Client.Jar = ambient
			response, err := IdentitytestPrivacyExportDownload(t, t.Context(), input)
			close(release)
			if err != nil || response == nil {
				t.Fatal("dialog consumed the pending download body before handoff")
			}
			wire, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(wire) != "native-raw-download-result" || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("Content-Digest") != "native-digest" || len(response.Cookies()) != 1 || calls.Load() != 2 {
				t.Fatal("dialog changed, retried or followed the native download result")
			}
			if ambient.reads.Load() != 0 || ambient.writes.Load() != 0 {
				t.Fatal("native download response cookie was adopted")
			}
		})
	}
}

func TestIdentitytestPrivacyExportDownloadCancellationAndCleanup(t *testing.T) {
	for _, stage := range []string{"issue", "download", "returned body", "owner cleanup"} {
		t.Run(stage, func(t *testing.T) {
			var calls atomic.Int32
			started := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if calls.Add(1) == 1 && stage != "issue" {
					writePrivacyDownloadTestIssue(w, 7)
					return
				}
				if stage == "returned body" || stage == "owner cleanup" {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
				}
				close(started)
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			input := privacyDownloadTestRequest(t, server)
			if stage == "owner cleanup" {
				var response *http.Response
				t.Run("owner", func(t *testing.T) {
					var err error
					response, err = IdentitytestPrivacyExportDownload(t, ctx, input)
					if err != nil {
						t.Fatal("download failed before owner cleanup")
					}
				})
				if _, err := response.Body.Read(make([]byte, 1)); err == nil {
					t.Fatal("owner cleanup left the response body open")
				}
				return
			}
			if stage == "returned body" {
				response, err := IdentitytestPrivacyExportDownload(t, ctx, input)
				if err != nil {
					t.Fatal("download failed before cancellation")
				}
				cancel()
				_, err = io.ReadAll(response.Body)
				_ = response.Body.Close()
				if !errors.Is(err, context.Canceled) {
					t.Fatal("cancellation did not stop the returned body")
				}
				return
			}
			stopped := make(chan struct{})
			go func() {
				defer close(stopped)
				select {
				case <-started:
					cancel()
				case <-ctx.Done():
				}
			}()
			response, err := IdentitytestPrivacyExportDownload(t, ctx, input)
			<-stopped
			wantCalls := int32(1)
			if stage == "download" {
				wantCalls = 2
			}
			if response != nil || !errors.Is(err, context.Canceled) || calls.Load() != wantCalls {
				t.Fatal("cancelled dialog continued, retried or lost original cancellation")
			}
		})
	}
}

func TestPrivacyExportDownloadRequestRedactsCustody(t *testing.T) {
	input := PrivacyExportDownloadRequest{Origin: "private-origin", CSRF: "private-csrf", Audience: "private-audience", JobID: "private-job"}
	for _, text := range []string{fmt.Sprint(input), fmt.Sprintf("%+v", input), fmt.Sprintf("%#v", input)} {
		if text != "identitytest.PrivacyExportDownloadRequest([REDACTED])" {
			t.Fatal("request formatting disclosed private inputs")
		}
	}
	if wire, err := json.Marshal(input); err == nil || len(wire) != 0 {
		t.Fatal("request allowed implicit JSON export")
	}
	if wire, err := input.MarshalText(); err == nil || len(wire) != 0 {
		t.Fatal("request allowed implicit text export")
	}
}

func TestPrivacyExportDownloadRequestBodyOwnsErasure(t *testing.T) {
	wire := []byte(privacyDownloadTestCapability)
	body := &privacyExportDownloadRequestBody{wire: wire}
	for _, text := range []string{fmt.Sprint(body), fmt.Sprintf("%+v", body), fmt.Sprintf("%#v", body)} {
		if text != "identitytest.privacyExportDownloadRequestBody([REDACTED])" {
			t.Fatal("request body formatting disclosed a capability")
		}
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		for range 100 {
			_, _ = body.Read(make([]byte, 1))
		}
	})
	workers.Go(func() { _ = body.Close() })
	workers.Wait()
	if strings.Trim(string(wire), "\x00") != "" {
		t.Fatal("request body did not erase owned capability bytes")
	}
	if _, err := body.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal("closed capability body remained readable")
	}
	if err := body.Close(); err != nil {
		t.Fatal("request body close was not idempotent")
	}
}

func TestPrivacyExportDownloadRequestConstructionFailureErasesBody(t *testing.T) {
	wire := []byte(privacyDownloadTestCapability)
	response, err := privacyExportDownloadPost(t.Context(), nil, "https://[", "/invalid", http.Cookie{}, "", wire)
	if response != nil || err == nil || strings.Trim(string(wire), "\x00") != "" {
		t.Fatal("construction failure retained capability bytes")
	}
}

func TestIdentitytestPrivacyExportDownloadInvalidInputsNeverIssue(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*PrivacyExportDownloadRequest)
	}{
		{"missing job", func(r *PrivacyExportDownloadRequest) { r.JobID = "" }},
		{"invalid job", func(r *PrivacyExportDownloadRequest) { r.JobID = "not-a-native-job" }},
		{"missing version", func(r *PrivacyExportDownloadRequest) { r.ExpectedVersion = 0 }},
		{"missing audience", func(r *PrivacyExportDownloadRequest) { r.Audience = "" }},
		{"invalid audience", func(r *PrivacyExportDownloadRequest) { r.Audience = "not an audience" }},
		{"missing synchronizer", func(r *PrivacyExportDownloadRequest) { r.CSRF = "" }},
		{"missing session", func(r *PrivacyExportDownloadRequest) { r.Session = SessionFixture{} }},
		{"closed session", func(r *PrivacyExportDownloadRequest) { r.Session.state.close() }},
		{"foreign cookie origin", func(r *PrivacyExportDownloadRequest) { r.Origin = "https://127.0.0.1:1" }},
		{"unverified TLS", func(r *PrivacyExportDownloadRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *PrivacyExportDownloadRequest) { r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(503) }))
			t.Cleanup(server.Close)
			input := privacyDownloadTestRequest(t, server)
			scenario.change(&input)
			response, err := IdentitytestPrivacyExportDownload(t, t.Context(), input)
			if err == nil || response != nil || calls.Load() != 0 {
				t.Fatal("invalid local inputs issued a capability")
			}
		})
	}
}

func TestIdentitytestPrivacyExportDownloadDoesNotRetryUncertainIO(t *testing.T) {
	for _, stage := range []string{"issue", "download"} {
		t.Run(stage, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if calls.Add(1) == 1 && stage == "download" {
					writePrivacyDownloadTestIssue(w, 7)
					return
				}
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("could not interrupt fixture connection")
					return
				}
				_ = connection.Close()
			}))
			t.Cleanup(server.Close)
			response, err := IdentitytestPrivacyExportDownload(t, t.Context(), privacyDownloadTestRequest(t, server))
			wantCalls := int32(1)
			if stage == "download" {
				wantCalls = 2
			}
			if err == nil || response != nil || calls.Load() != wantCalls {
				t.Fatal("uncertain original IO was retried or returned as success")
			}
			if strings.Contains(err.Error(), server.URL) || strings.Contains(err.Error(), "EOF") {
				t.Fatal("uncertain IO disclosed transport details")
			}
		})
	}
}

func privacyDownloadTestRequest(t testing.TB, server *httptest.Server) PrivacyExportDownloadRequest {
	t.Helper()
	base := cookieRefreshServerRequest(t, server)
	return PrivacyExportDownloadRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, CSRF: base.CSRF,
		JobID: identity.PrivacyExportJobID("AQIDBAUGBwgJCgsMDQ4PEA"), ExpectedVersion: 7, Audience: "privacy-fixture"}
}

func writePrivacyDownloadTestIssue(w http.ResponseWriter, version uint64) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Capability string    `json:"capability"`
		ExpiresAt  time.Time `json:"expiresAt"`
		Version    uint64    `json:"version"`
	}{privacyDownloadTestCapability, time.Date(2035, 1, 1, 0, 0, 0, 0, time.UTC), version})
}

func assertPrivacyDownloadTestWire(t *testing.T, r *http.Request, input PrivacyExportDownloadRequest, issue bool) {
	t.Helper()
	path := "/v1/privacy-export/download"
	want := map[string]any{"jobID": string(input.JobID), "capability": privacyDownloadTestCapability}
	csrf := ""
	if issue {
		path += "-capability-issue"
		want = map[string]any{"jobID": string(input.JobID), "expectedVersion": float64(input.ExpectedVersion), "audience": input.Audience}
		csrf = input.CSRF
	}
	if r.ProtoMajor != 1 || r.Method != "POST" || r.URL.Path != path || r.URL.EscapedPath() != path || r.URL.RawQuery != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength <= 0 {
		t.Error("dialog changed the exact query-free native HTTP/1 POST")
	}
	wire, err := io.ReadAll(r.Body)
	var fields map[string]any
	if err != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != len(want) {
		t.Error("dialog changed native request fields")
		return
	}
	for name, value := range want {
		if fields[name] != value {
			t.Error("dialog changed original native request value")
		}
	}
	if r.Header.Get("Origin") != input.Origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != csrf || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
		t.Error("dialog changed native Origin, synchronizer or alternate authority")
	}
	cookies := r.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != cookieRefreshTestOriginal {
		t.Error("dialog did not preserve the original adopted cookie")
	}
}
