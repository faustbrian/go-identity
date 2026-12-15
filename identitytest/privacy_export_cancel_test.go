package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestIdentitytestPrivacyExportCancelExactOriginalAndExplicitRepeat(t *testing.T) {
	var calls atomic.Int32
	var input PrivacyExportCancelRequest
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assertPrivacyCancelTestWire(t, r, input)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, `{"status":"cancelled","erasureStatus":"erasure-pending","erasureOperation":{"operationID":"AQIDBAUGBwgJCgsMDQ4PEA","generation":7,"reconciliationRequired":true}}`)
	}))
	t.Cleanup(server.Close)
	input = privacyCancelTestRequest(t, server)
	ambient := &auditExportTestJar{}
	input.Client.Jar = ambient
	input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("borrowed redirect policy used"); return nil }
	transport := input.Client.Transport
	var original identity.PrivacyExportCancelResult
	for attempt := range 2 {
		response, err := IdentitytestPrivacyExportCancel(t, t.Context(), input)
		if err != nil || response == nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
			t.Fatal("original cancellation failed over verified TLS")
		}
		var result identity.PrivacyExportCancelResult
		err = json.NewDecoder(response.Body).Decode(&result)
		_ = response.Body.Close()
		if err != nil || result.Validate() != nil || result.Status != identity.PrivacyExportCancelled || result.ErasureStatus != identity.PrivacyExportErasurePending {
			t.Fatal("cancellation changed the native pending result into an erasure claim")
		}
		if attempt == 0 {
			original = result
		} else if !reflect.DeepEqual(result, original) {
			t.Fatal("explicit repeat changed the retained native operation")
		}
		if response.Request.GetBody != nil || response.Request.Header.Get("Idempotency-Key") != "" {
			t.Fatal("cancellation acquired automatic replay authority")
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > maximumPasswordLoginTime {
			t.Fatal("cancellation did not bound the returned response lifetime")
		}
		if _, err := response.Request.Body.Read(make([]byte, 1)); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal("spent request body remains readable after handoff")
		}
	}
	if calls.Load() != 2 || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || input.Client.Transport != transport || input.Client.Jar != ambient || input.Client.Timeout != 0 {
		t.Fatal("cancellation changed borrowed custody or performed extra requests")
	}
}

func TestIdentitytestPrivacyExportCancelPreservesUnreadNativeResults(t *testing.T) {
	for _, state := range []struct {
		status int
		body   string
	}{
		{200, `{"status":"cancelled","erasureStatus":"not-required"}`},
		{200, `{"status":"cancelled","erasureStatus":"erasure-pending","erasureOperation":{"operationID":"AQIDBAUGBwgJCgsMDQ4PEA","generation":7,"reconciliationRequired":true}}`},
		{200, `{"status":"cancelled","erasureStatus":"erasure-outcome-unknown","erasureOperation":{"operationID":"AQIDBAUGBwgJCgsMDQ4PEA","generation":7,"reconciliationRequired":true}}`},
		{200, `{"status":"cancelled","erasureStatus":"erased","erasureOperation":{"operationID":"AQIDBAUGBwgJCgsMDQ4PEA","generation":7,"reconciliationRequired":false}}`},
		{200, `{"status":"cancelled","erasureStatus":"retained-encrypted-under-hold","erasureOperation":{"operationID":"AQIDBAUGBwgJCgsMDQ4PEA","generation":7,"reconciliationRequired":false}}`},
		{403, `{"error":"origin_or_csrf_denied"}`},
		{409, `{"error":"version_conflict"}`},
		{429, `{"error":"rate_limited"}`},
		{503, `{"error":"unknown_commit"}`},
		{307, `native redirect`},
	} {
		t.Run(fmt.Sprint(state.status)+state.body, func(t *testing.T) {
			var calls atomic.Int32
			release := make(chan struct{})
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("Location", "/must-not-follow")
				w.Header().Set("Set-Cookie", "__Host-identity=not-adopted; Path=/; Secure; HttpOnly")
				w.WriteHeader(state.status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, state.body)
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			response, err := IdentitytestPrivacyExportCancel(t, t.Context(), privacyCancelTestRequest(t, server))
			close(release)
			if err != nil || response == nil {
				t.Fatal("cancellation read the native body before handoff")
			}
			wire, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(wire) != state.body || response.StatusCode != state.status || response.Header.Get("Retry-After") != "7" || response.Header.Get("Cache-Control") != "no-store" || len(response.Cookies()) != 1 || calls.Load() != 1 {
				t.Fatal("cancellation changed, followed or retried the native result")
			}
			if state.status == 200 {
				var result identity.PrivacyExportCancelResult
				if json.Unmarshal(wire, &result) != nil || result.Validate() != nil {
					t.Fatal("original typed native cleanup projection was not preserved")
				}
			}
		})
	}
}

func TestIdentitytestPrivacyExportCancelBoundedLifetime(t *testing.T) {
	for _, stage := range []string{"request", "returned body", "owner cleanup"} {
		t.Run(stage, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if stage != "request" {
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
				}
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			input := privacyCancelTestRequest(t, server)
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			if stage == "owner cleanup" {
				var response *http.Response
				t.Run("owner", func(t *testing.T) {
					var err error
					response, err = IdentitytestPrivacyExportCancel(t, ctx, input)
					if err != nil {
						t.Fatal("cancellation failed before cleanup")
					}
				})
				if _, err := response.Body.Read(make([]byte, 1)); err == nil {
					t.Fatal("owner cleanup left the response body open")
				}
				return
			}
			if stage == "returned body" {
				response, err := IdentitytestPrivacyExportCancel(t, ctx, input)
				if err != nil {
					t.Fatal("cancellation failed before body cancellation")
				}
				cancel()
				_, err = io.ReadAll(response.Body)
				_ = response.Body.Close()
				if !errors.Is(err, context.Canceled) {
					t.Fatal("returned body ignored original cancellation")
				}
				return
			}
			input.Client.Timeout = 50 * time.Millisecond
			response, err := IdentitytestPrivacyExportCancel(t, ctx, input)
			if err == nil || response != nil || strings.Contains(err.Error(), input.Origin) {
				t.Fatal("shorter client bound was ignored or disclosed the target")
			}
		})
	}
}

func TestIdentitytestPrivacyExportCancelDoesNotRetryUncertainIO(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error("could not interrupt fixture connection")
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(server.Close)
	response, err := IdentitytestPrivacyExportCancel(t, t.Context(), privacyCancelTestRequest(t, server))
	if err == nil || response != nil || calls.Load() != 1 || strings.Contains(err.Error(), server.URL) || strings.Contains(err.Error(), "EOF") {
		t.Fatal("uncertain cancellation was retried, reported successful or disclosed transport details")
	}
}

func TestIdentitytestPrivacyExportCancelRejectsInvalidLocalInputs(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*PrivacyExportCancelRequest)
	}{
		{"missing job", func(r *PrivacyExportCancelRequest) { r.JobID = "" }},
		{"invalid job", func(r *PrivacyExportCancelRequest) { r.JobID = "not-a-native-job" }},
		{"missing version", func(r *PrivacyExportCancelRequest) { r.ExpectedVersion = 0 }},
		{"missing synchronizer", func(r *PrivacyExportCancelRequest) { r.CSRF = "" }},
		{"missing session", func(r *PrivacyExportCancelRequest) { r.Session = SessionFixture{} }},
		{"closed session", func(r *PrivacyExportCancelRequest) { r.Session.state.close() }},
		{"unverified TLS", func(r *PrivacyExportCancelRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *PrivacyExportCancelRequest) { r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(503) }))
			t.Cleanup(server.Close)
			input := privacyCancelTestRequest(t, server)
			scenario.change(&input)
			response, err := IdentitytestPrivacyExportCancel(t, t.Context(), input)
			if err == nil || response != nil || calls.Load() != 0 {
				t.Fatal("invalid local inputs sent a cancellation")
			}
		})
	}
}

func TestIdentitytestPrivacyExportCancelRejectsMissingOwnerAndContext(t *testing.T) {
	if response, err := IdentitytestPrivacyExportCancel(nil, t.Context(), PrivacyExportCancelRequest{}); err == nil || response != nil {
		t.Fatal("cancellation accepted a missing test owner")
	}
	if response, err := IdentitytestPrivacyExportCancel(t, nil, PrivacyExportCancelRequest{}); err == nil || response != nil {
		t.Fatal("cancellation accepted a missing context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestPrivacyExportCancel(t, ctx, PrivacyExportCancelRequest{}); !errors.Is(err, context.Canceled) || response != nil {
		t.Fatal("cancellation did not preserve original pre-cancellation")
	}
}

func TestPrivacyExportCancelRequestRedactsCustody(t *testing.T) {
	input := PrivacyExportCancelRequest{Origin: "private-origin", CSRF: "private-synchronizer", JobID: "private-job"}
	for _, rendered := range []string{fmt.Sprint(input), fmt.Sprintf("%+v", input), fmt.Sprintf("%#v", &input)} {
		if strings.Contains(rendered, "private-") {
			t.Fatal("format disclosed borrowed cancellation custody")
		}
	}
	if _, err := json.Marshal(input); err == nil {
		t.Fatal("JSON exported cancellation custody")
	}
	if _, err := input.MarshalText(); err == nil {
		t.Fatal("text exported cancellation custody")
	}
}

func privacyCancelTestRequest(t testing.TB, server *httptest.Server) PrivacyExportCancelRequest {
	t.Helper()
	base := cookieRefreshServerRequest(t, server)
	return PrivacyExportCancelRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, CSRF: base.CSRF,
		JobID: identity.PrivacyExportJobID("AQIDBAUGBwgJCgsMDQ4PEA"), ExpectedVersion: 7}
}

func assertPrivacyCancelTestWire(t *testing.T, r *http.Request, input PrivacyExportCancelRequest) {
	t.Helper()
	if r.ProtoMajor != 1 || r.Method != "POST" || r.URL.Path != "/v1/privacy-export/cancel" || r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength <= 0 {
		t.Error("cancellation changed the exact query-free native HTTP/1 POST")
	}
	wire, err := io.ReadAll(r.Body)
	var fields map[string]any
	if err != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 2 || fields["jobID"] != string(input.JobID) || fields["expectedVersion"] != float64(input.ExpectedVersion) {
		t.Error("cancellation changed original job or expected version")
	}
	if r.Header.Get("Origin") != input.Origin || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != input.CSRF || r.Header.Get("Idempotency-Key") != "" || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
		t.Error("cancellation changed original synchronizer, origin or authority")
	}
	cookies := r.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != cookieRefreshTestOriginal {
		t.Error("cancellation replaced the original adopted browser cookie")
	}
}
