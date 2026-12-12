package identitytest

import (
	"context"
	"encoding/hex"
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
)

func TestIdentitytestAuditExportPreservesOriginalIntentAndExplicitRepeat(t *testing.T) {
	for _, format := range []string{"jsonl", "csv"} {
		t.Run(format, func(t *testing.T) {
			var calls atomic.Int32
			var first string
			var input AuditExportRequest
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				call := calls.Add(1)
				wire, err := io.ReadAll(r.Body)
				var fields map[string]json.RawMessage
				var intent struct {
					InvestigationID                     identity.InvestigationID `json:"investigationId"`
					QueryDigest, Format, Reason, Cursor string
					MaximumRecords                      uint32
					MaximumBytes                        uint64
				}
				if err != nil || json.Unmarshal(wire, &fields) != nil || len(fields) != 7 || fields["investigationId"] == nil || fields["investigationID"] != nil ||
					json.Unmarshal(wire, &intent) != nil || intent.InvestigationID != input.InvestigationID || intent.QueryDigest != hex.EncodeToString(input.QueryDigest[:]) ||
					intent.Format != format || intent.MaximumRecords != 10000 || intent.MaximumBytes != 64<<20 || intent.Reason != input.Reason || intent.Cursor != input.Cursor {
					t.Error("export changed the exact native investigation, digest, representation, bounds, reason or opaque cursor")
				}
				if call == 1 {
					first = string(wire)
				} else if first != string(wire) {
					t.Error("explicit original-key export repeat changed its exact wire intent")
				}
				assertAuditExportWire(t, r, input)
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Digest", "native-original-digest")
				w.Header().Set("X-Audit-ID", "native-original-audit")
				_, _ = io.WriteString(w, "native-original-raw-export\n")
			}))
			t.Cleanup(server.Close)
			input = auditExportTestRequest(t, server)
			input.ExportFormat, input.MaximumRecords, input.MaximumBytes = format, 10000, 64<<20
			input.InvestigationID = "Investigation:Original/part+query?=&%"
			input.Reason, input.Cursor = strings.Repeat("a", 508)+".-_9", strings.Repeat("!~.+=&%", 146)+"!?"
			input.RequestKey = "!#$%&'*+-.^_`|~" + strings.Repeat("a", 241)
			for range 2 {
				response, err := IdentitytestAuditExport(t, t.Context(), input)
				if err != nil || response == nil || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 {
					t.Fatal("original export did not return over verified TLS")
				}
				wire, err := io.ReadAll(response.Body)
				_ = response.Body.Close()
				if err != nil || string(wire) != "native-original-raw-export\n" || response.Header.Get("Content-Digest") != "native-original-digest" || response.Header.Get("X-Audit-ID") != "native-original-audit" || response.Request.GetBody != nil {
					t.Fatal("export changed raw original response bytes, metadata or replay ownership")
				}
			}
			if calls.Load() != 2 {
				t.Fatal("export performed calls beyond the two explicit original-key operations")
			}
		})
	}
}

func TestIdentitytestAuditExportPreservesUnreadNativeResponses(t *testing.T) {
	for _, status := range []int{200, 400, 403, 409, 429, 503, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			release := make(chan struct{})
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Location", "https://foreign.invalid/private")
				w.Header().Set("Retry-After", "7")
				w.Header().Set("X-CSRF-Token", "synthetic-not-adopted")
				http.SetCookie(w, &http.Cookie{Name: "__Host-identity", Value: "synthetic-not-adopted", Path: "/", Secure: true, HttpOnly: true})
				w.WriteHeader(status)
				w.(http.Flusher).Flush()
				select {
				case <-release:
					_, _ = io.WriteString(w, "native-raw-or-error\n")
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(server.Close)
			input := auditExportTestRequest(t, server)
			ambient := &auditExportTestJar{}
			input.Client.Jar = ambient
			input.Client.CheckRedirect = func(*http.Request, []*http.Request) error { t.Error("export used caller redirect policy"); return nil }
			originalTransport, originalJar := input.Client.Transport, input.Client.Jar
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			response, err := IdentitytestAuditExport(t, ctx, input)
			close(release)
			if err != nil || response == nil {
				t.Fatal("export read the unavailable native response body before handoff")
			}
			wire, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			if err != nil || string(wire) != "native-raw-or-error\n" || response.StatusCode != status || response.Header.Get("Retry-After") != "7" || response.Header.Get("X-CSRF-Token") != "synthetic-not-adopted" || len(response.Cookies()) != 1 || calls.Load() != 1 {
				t.Fatal("export consumed, translated or retried a native result")
			}
			deadline, _ := response.Request.Context().Deadline()
			want, _ := ctx.Deadline()
			if !deadline.Equal(want) || ambient.reads.Load() != 0 || ambient.writes.Load() != 0 || input.Client.Transport != originalTransport || input.Client.Jar != originalJar || input.Client.Timeout != 0 {
				t.Fatal("export changed borrowed client custody or the earlier caller deadline")
			}
		})
	}
}

func TestIdentitytestAuditExportRejectsInvalidInputsBeforeIO(t *testing.T) {
	for _, scenario := range []struct {
		name   string
		change func(*AuditExportRequest)
	}{
		{"missing investigation", func(r *AuditExportRequest) { r.InvestigationID = "" }},
		{"oversized investigation", func(r *AuditExportRequest) { r.InvestigationID = identity.InvestigationID(strings.Repeat("i", 129)) }},
		{"whitespace investigation", func(r *AuditExportRequest) { r.InvestigationID = "not valid" }},
		{"empty digest", func(r *AuditExportRequest) { r.QueryDigest = [32]byte{} }},
		{"unknown format", func(r *AuditExportRequest) { r.ExportFormat = "JSONL" }},
		{"empty records", func(r *AuditExportRequest) { r.MaximumRecords = 0 }},
		{"excess records", func(r *AuditExportRequest) { r.MaximumRecords = 10001 }},
		{"empty bytes", func(r *AuditExportRequest) { r.MaximumBytes = 0 }},
		{"excess bytes", func(r *AuditExportRequest) { r.MaximumBytes = 64<<20 + 1 }},
		{"empty reason", func(r *AuditExportRequest) { r.Reason = "" }},
		{"oversized reason", func(r *AuditExportRequest) { r.Reason = strings.Repeat("r", 513) }},
		{"non-native reason", func(r *AuditExportRequest) { r.Reason = "Reviewed" }},
		{"oversized cursor", func(r *AuditExportRequest) { r.Cursor = strings.Repeat("c", 1025) }},
		{"cursor control", func(r *AuditExportRequest) { r.Cursor = "opaque\n" }},
		{"cursor non-ASCII", func(r *AuditExportRequest) { r.Cursor = "opaque-Ü" }},
		{"empty key", func(r *AuditExportRequest) { r.RequestKey = "" }},
		{"invalid key", func(r *AuditExportRequest) { r.RequestKey = "not a token" }},
		{"excess key", func(r *AuditExportRequest) { r.RequestKey = strings.Repeat("k", 257) }},
		{"empty CSRF", func(r *AuditExportRequest) { r.CSRF = "" }},
		{"noncanonical CSRF", func(r *AuditExportRequest) { r.CSRF += "=" }},
		{"unadopted session", func(r *AuditExportRequest) { r.Session = SessionFixture{} }},
		{"foreign cookie origin", func(r *AuditExportRequest) { r.Origin = "https://127.0.0.1:1" }},
		{"HTTP origin", func(r *AuditExportRequest) { r.Origin = strings.Replace(r.Origin, "https:", "http:", 1) }},
		{"origin path", func(r *AuditExportRequest) { r.Origin += "/" }},
		{"no client", func(r *AuditExportRequest) { r.Client = nil }},
		{"unverified TLS", func(r *AuditExportRequest) {
			r.Client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
		}},
		{"HTTP2 opt-in", func(r *AuditExportRequest) { r.Client.Transport.(*http.Transport).ForceAttemptHTTP2 = true }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
			t.Cleanup(server.Close)
			input := auditExportTestRequest(t, server)
			scenario.change(&input)
			response, err := IdentitytestAuditExport(t, t.Context(), input)
			if _, invalid := errors.AsType[identity.InvalidInputError](err); !invalid || response != nil || calls.Load() != 0 {
				t.Fatal("invalid export custody or intent reached network IO")
			}
		})
	}
}

func TestIdentitytestAuditExportLifetimeAndUncertainIO(t *testing.T) {
	for _, owner := range []testing.TB{nil, (*testing.T)(nil)} {
		if response, err := IdentitytestAuditExport(owner, context.Background(), AuditExportRequest{}); response != nil || err == nil {
			t.Fatal("export accepted absent lifecycle owner")
		}
	}
	if response, err := IdentitytestAuditExport(t, nil, AuditExportRequest{}); response != nil || err == nil {
		t.Fatal("export accepted absent context")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if response, err := IdentitytestAuditExport(t, ctx, AuditExportRequest{}); response != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("export lost original cancellation")
	}
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = connection.Close()
		}
	}))
	t.Cleanup(server.Close)
	input := auditExportTestRequest(t, server)
	response, err := IdentitytestAuditExport(t, t.Context(), input)
	if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable || response != nil || calls.Load() != 1 {
		t.Fatal("uncertain export IO was repeated or lost its fixed failure")
	}
	if strings.Contains(err.Error(), input.Origin) || strings.Contains(err.Error(), input.RequestKey) {
		t.Fatal("export error exposed transport or private original key")
	}

	blocking := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	t.Cleanup(blocking.Close)
	input = auditExportTestRequest(t, blocking)
	t.Run("response owner", func(t *testing.T) {
		response, err = IdentitytestAuditExport(t, context.Background(), input)
		if err != nil || response == nil || response.Request.Context().Err() != nil {
			t.Fatal("export canceled the raw body before handoff")
		}
		deadline, bounded := response.Request.Context().Deadline()
		if !bounded || time.Until(deadline) <= 0 || time.Until(deadline) > 8*time.Second {
			t.Fatal("export failed to bound response IO")
		}
	})
	if response == nil || response.Request.Context().Err() == nil {
		t.Fatal("test cleanup did not cancel export body ownership")
	}
	if _, err := response.Body.Read(make([]byte, 1)); err == nil {
		t.Fatal("test cleanup did not close the export body")
	}
}

func TestIdentitytestAuditExportPreservesEarlierDeadlinesAndFixtureLifetime(t *testing.T) {
	for _, clientTimeout := range []bool{false, true} {
		t.Run(fmt.Sprint(clientTimeout), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				<-r.Context().Done()
			}))
			t.Cleanup(server.Close)
			input := auditExportTestRequest(t, server)
			ctx := t.Context()
			if clientTimeout {
				input.Client.Timeout = 50 * time.Millisecond
			} else {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
			}
			response, err := IdentitytestAuditExport(t, ctx, input)
			if response != nil || err == nil {
				t.Fatal("export ignored earlier client or context deadline")
			}
			if !clientTimeout && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("export lost original caller deadline")
			}
			if clientTimeout {
				if _, unavailable := errors.AsType[identity.UnavailableError](err); !unavailable {
					t.Fatal("export exposed private timeout details instead of its fixed result")
				}
			}
		})
	}
	var expired AuditExportRequest
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("cleaned-up export fixture reached network") }))
	t.Cleanup(server.Close)
	t.Run("fixture owner", func(t *testing.T) { expired = auditExportTestRequest(t, server) })
	if response, err := IdentitytestAuditExport(t, t.Context(), expired); response != nil || err == nil {
		t.Fatal("export accepted a cleaned-up original fixture")
	}
}

func TestIdentitytestAuditExportOmitsUnselectedCursor(t *testing.T) {
	base := cookieRefreshTestRequest(t, "https://127.0.0.1:8443", false)
	input := AuditExportRequest{InvestigationID: "native-original", QueryDigest: [32]byte{1}, ExportFormat: "jsonl", MaximumRecords: 1, MaximumBytes: 1, Reason: "reviewed", Session: base.Session}
	body, err := auditExportBody(input)
	var fields map[string]json.RawMessage
	if err != nil || json.Unmarshal(body, &fields) != nil || len(fields) != 6 || fields["cursor"] != nil || string(fields["maximumBytes"]) != "1" || string(fields["maximumRecords"]) != "1" {
		t.Fatal("export invented a continuation or changed minimum native bounds")
	}
}

func TestAuditExportRequestRedactsCustody(t *testing.T) {
	input := AuditExportRequest{Origin: "private-origin", CSRF: "private-proof", RequestKey: "private-key", InvestigationID: "private-investigation", Cursor: "private-cursor"}
	for _, text := range []string{fmt.Sprint(input), fmt.Sprintf("%+v", input), fmt.Sprintf("%#v", input)} {
		if text != "identitytest.AuditExportRequest([REDACTED])" {
			t.Fatal("export formatting disclosed private intent or custody")
		}
	}
	if data, err := json.Marshal(input); err == nil || len(data) != 0 {
		t.Fatal("export allowed implicit JSON export")
	}
	if data, err := input.MarshalText(); err == nil || len(data) != 0 {
		t.Fatal("export allowed implicit textual export")
	}
}

func auditExportTestRequest(t testing.TB, server *httptest.Server) AuditExportRequest {
	t.Helper()
	base := cookieRefreshServerRequest(t, server)
	return AuditExportRequest{Client: base.Client, Origin: base.Origin, Session: base.Session, CSRF: base.CSRF, RequestKey: "original-audit-export-key",
		InvestigationID: "Original-Investigation", QueryDigest: [32]byte{1, 2, 255}, ExportFormat: "jsonl", MaximumRecords: 1, MaximumBytes: 1 << 20, Reason: "reviewed"}
}

func assertAuditExportWire(t *testing.T, r *http.Request, input AuditExportRequest) {
	t.Helper()
	if r.ProtoMajor != 1 || r.Method != http.MethodPost || r.URL.Path != "/v1/audit/export" || r.URL.EscapedPath() != "/v1/audit/export" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Trailer) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength <= 0 || r.ContentLength > 4096 {
		t.Error("export changed its native bounded query-free HTTP/1 POST")
	}
	if r.Header.Get("Origin") != input.Origin || len(r.Header.Values("Origin")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-CSRF-Token") != input.CSRF || len(r.Header.Values("X-CSRF-Token")) != 1 || r.Header.Get("Idempotency-Key") != input.RequestKey || len(r.Header.Values("Idempotency-Key")) != 1 {
		t.Error("export changed exact native Origin, synchronizer or key custody")
	}
	cookies := r.Cookies()
	if len(cookies) != 1 || cookies[0].Name != "__Host-identity" || cookies[0].Value != cookieRefreshTestOriginal || r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "" {
		t.Error("export changed original ordinary cookie custody or added alternate authority")
	}
}

type auditExportTestJar struct{ reads, writes atomic.Int32 }

func (j *auditExportTestJar) Cookies(*url.URL) []*http.Cookie {
	j.reads.Add(1)
	return nil
}

func (j *auditExportTestJar) SetCookies(*url.URL, []*http.Cookie) { j.writes.Add(1) }
