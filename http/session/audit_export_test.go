package sessionhttp_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

const auditExportJSON = `{"investigationId":"Case-17","queryDigest":"0101010101010101010101010101010101010101010101010101010101010101","format":"jsonl","maximumRecords":10000,"maximumBytes":67108864,"reason":"case_review","cursor":"opaque.cursor"}`
const auditExportContent = "{\"event\":\"allowed\"}\n"

func FuzzAuditExportJSON(f *testing.F) {
	for _, body := range []string{auditExportJSON, `{}`, `null`, strings.TrimSuffix(auditExportJSON, "}") + `,"format":"csv"}`} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 2048 {
			return
		}
		n, rate, c := auditExportFixture(t)
		n.change = func(out *sessionhttp.AuditExportResult) {
			out.ContentLength = min(out.ContentLength, n.input.MaximumBytes)
		}
		w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(body))
		if w.Code != http.StatusOK {
			if w.Code != http.StatusBadRequest || n.calls != 0 || rate.calls != 0 {
				t.Fatal("malformed JSON reached native or unexpected status", w.Code)
			}
			return
		}
		if n.calls != 1 || rate.calls != 1 || !n.body.closed || n.input.MaximumRecords == 0 || n.input.MaximumRecords > 10000 || n.input.MaximumBytes == 0 || n.input.MaximumBytes > 67108864 || !n.input.InvestigationID.Valid() || n.input.QueryDigest == ([32]byte{}) || n.input.Format != "jsonl" && n.input.Format != "csv" {
			t.Fatal("accepted JSON lost export bounds, identity or single admission")
		}
	})
}

type auditExportBody struct {
	io.Reader
	closed    bool
	read      int
	readCalls int
}

func (b *auditExportBody) Read(p []byte) (int, error) {
	b.readCalls++
	n, err := b.Reader.Read(p)
	b.read += n
	return n, err
}
func (b *auditExportBody) Close() error { b.closed = true; return nil }

type auditExportNative struct {
	input             sessionhttp.AuditExportInput
	calls, admissions int
	actor             identity.UserID
	err               error
	change            func(*sessionhttp.AuditExportResult)
	bounded           func(context.Context) context.Context
	body              *auditExportBody
	ignoreAdmission   bool
}

func (n *auditExportNative) AuditExportWithAdmission(ctx context.Context, in sessionhttp.AuditExportInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditExportResult, error) {
	n.calls++
	n.input = in
	if n.bounded != nil {
		ctx = n.bounded(ctx)
	}
	for range n.admissions {
		if err := admit(ctx, n.actor); err != nil && !n.ignoreAdmission {
			return sessionhttp.AuditExportResult{}, err
		}
	}
	out := sessionhttp.AuditExportResult{Stream: n.body, ContentLength: uint64(len(auditExportContent)), ContentDigest: sha256.Sum256([]byte(auditExportContent)), ContinuationCursor: "next.cursor", AuditID: "audit:Case-17"}
	if n.change != nil {
		n.change(&out)
	}
	return out, n.err
}

type auditExportRate struct {
	calls int
	actor identity.UserID
	facts identityhttp.NetworkFacts
	retry time.Duration
	err   error
}

func (*auditExportRate) Configured() bool { return true }
func (r *auditExportRate) AdmitAuditExport(_ context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	r.calls++
	r.actor, r.facts = actor, facts
	return r.retry, r.err
}

func auditExportFixture(t testing.TB) (*auditExportNative, *auditExportRate, sessionhttp.AuditExportConfig) {
	t.Helper()
	_, _, policy := auditPolicyFixture(t)
	n := &auditExportNative{admissions: 1, actor: "current-exporter", body: &auditExportBody{Reader: strings.NewReader(auditExportContent)}}
	r := &auditExportRate{}
	return n, r, sessionhttp.AuditExportConfig{Network: policy.Network, TrustedOrigins: policy.TrustedOrigins, OriginalCookieName: policy.OriginalCookieName, Native: n, Rate: r, MaximumDuration: time.Second}
}

func auditExportRequest(body string) *http.Request {
	r := auditPolicyRequest(body)
	r.URL.Path = "/v1/audit/export"
	r.RequestURI = r.URL.RequestURI()
	return r
}

func auditExportHandler(t testing.TB, c sessionhttp.AuditExportConfig) http.Handler {
	t.Helper()
	op, err := sessionhttp.NewAuditExportOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	return op.Handler
}

func serveAuditExport(t testing.TB, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("export response lost privacy or changed cookies")
	}
	for _, secret := range []string{auditPolicyToken(2), auditPolicyToken(3), auditPolicyKey, "case_review", "private diagnostic"} {
		if strings.Contains(w.Body.String()+fmt.Sprint(w.Header()), secret) {
			t.Fatal("export disclosed private input or diagnostics")
		}
	}
	return w
}

func TestAuditExportPreservesIntentAndStreamsExactRepresentation(t *testing.T) {
	for _, format := range []string{"jsonl", "csv"} {
		t.Run(format, func(t *testing.T) {
			n, rate, c := auditExportFixture(t)
			r := auditExportRequest(strings.Replace(auditExportJSON, `"jsonl"`, `"`+format+`"`, 1))
			w := serveAuditExport(t, auditExportHandler(t, c), r)
			if w.Code != 200 || w.Body.String() != auditExportContent || !n.body.closed || rate.calls != 1 || n.calls != 1 {
				t.Fatalf("export failed: status=%d native=%d quota=%d", w.Code, n.calls, rate.calls)
			}
			media := "application/x-ndjson"
			filename := "audit-export.jsonl"
			if format == "csv" {
				media = "text/csv"
				filename = "audit-export.csv"
			}
			if w.Header().Get("Content-Type") != media || w.Header().Get("Content-Disposition") != `attachment; filename="`+filename+`"` || w.Header().Get("Content-Length") != strconv.Itoa(len(auditExportContent)) || w.Header().Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(sha256Digest(auditExportContent))+":" {
				t.Fatal("export wire metadata disagrees with stream")
			}
			if w.Header().Get("X-Audit-ID") != "audit:Case-17" || w.Header().Get("X-Continuation-Cursor") != "next.cursor" {
				t.Fatal("export lost protected audit or continuation")
			}
			proof, _ := n.input.CSRF.Reveal()
			wantKey, _ := identity.NewIdempotencyKey([]byte(auditPolicyKey))
			wantDigest, _ := wantKey.Digest([32]byte{1})
			gotDigest, _ := n.input.Key.Digest([32]byte{1})
			if n.input.TenantID != "tenant-a" || n.input.Bearer.Token() != auditPolicyToken(3) || proof != auditPolicyToken(2) || wantDigest != gotDigest || string(n.input.InvestigationID) != "Case-17" || hex.EncodeToString(n.input.QueryDigest[:]) != strings.Repeat("01", 32) || n.input.Format != format || n.input.MaximumRecords != 10000 || n.input.MaximumBytes != 67108864 || n.input.Reason != "case_review" || n.input.Cursor != "opaque.cursor" {
				t.Fatal("export normalized exact input or lost original custody")
			}
			if rate.actor != n.actor || rate.facts.TenantID() != "tenant-a" || rate.facts.ClientIP().String() != "198.51.100.7" {
				t.Fatal("quota did not use authenticated actor and mapped network")
			}
		})
	}
}

func sha256Digest(value string) []byte { digest := sha256.Sum256([]byte(value)); return digest[:] }

func TestAuditExportEmptyJSONLRequiresExactEmptyDigest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		format string
		digest [32]byte
		cursor string
		status int
	}{
		{"empty-jsonl", "jsonl", sha256.Sum256(nil), "", http.StatusOK},
		{"hidden-rows-continuation", "jsonl", sha256.Sum256(nil), "next.cursor", http.StatusOK},
		{"bogus-empty-digest", "jsonl", sha256.Sum256([]byte("not empty")), "", http.StatusServiceUnavailable},
		{"empty-csv", "csv", sha256.Sum256(nil), "", http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := auditExportFixture(t)
			n.change = func(out *sessionhttp.AuditExportResult) {
				out.ContentLength = 0
				out.ContentDigest = tc.digest
				out.ContinuationCursor = tc.cursor
			}
			body := strings.Replace(auditExportJSON, `"jsonl"`, `"`+tc.format+`"`, 1)
			w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(body))
			if w.Code != tc.status || !n.body.closed || n.body.readCalls != 0 || rate.calls != 1 {
				t.Fatal("empty export was rejected, copied or left open", w.Code)
			}
			if tc.status == http.StatusOK {
				if w.Body.Len() != 0 || w.Header().Get("Content-Length") != "0" || w.Header().Get("Content-Type") != "application/x-ndjson" || w.Header().Get("Content-Digest") != "sha-256=:"+base64.StdEncoding.EncodeToString(tc.digest[:])+":" || w.Header().Get("X-Audit-ID") != "audit:Case-17" || w.Header().Get("X-Continuation-Cursor") != tc.cursor {
					t.Fatal("empty JSONL lost exact export metadata")
				}
			} else if w.Header().Get("X-Audit-ID") != "" || w.Header().Get("Content-Digest") != "" {
				t.Fatal("invalid empty export disclosed success metadata")
			}
		})
	}
}

func TestAuditExportRejectsMalformedTransportBeforeNative(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"query":            func(r *http.Request) { r.URL.RawQuery = "tenantID=other" },
		"empty-query":      func(r *http.Request) { r.URL.ForceQuery = true },
		"http":             func(r *http.Request) { r.TLS = nil },
		"foreign-origin":   func(r *http.Request) { r.Header.Set("Origin", "https://other.example") },
		"missing-origin":   func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Referer", "https://tenant.example/") },
		"duplicate-origin": func(r *http.Request) { r.Header.Add("Origin", "https://tenant.example") },
		"cookie":           func(r *http.Request) { r.Header.Del("Cookie") },
		"duplicate-cookie": func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "__Host-identity_session", Value: auditPolicyToken(3)})
		},
		"bearer":        func(r *http.Request) { r.Header.Set("Authorization", "Bearer alternate") },
		"api-key":       func(r *http.Request) { r.Header.Set("X-API-Key", "alternate") },
		"csrf":          func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"csrf-alias":    func(r *http.Request) { r.Header.Set("CSRFToken", auditPolicyToken(2)) },
		"csrf-cookie":   func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "csrf_token", Value: auditPolicyToken(2)}) },
		"key":           func(r *http.Request) { r.Header.Del("Idempotency-Key") },
		"key-duplicate": func(r *http.Request) { r.Header.Add("Idempotency-Key", auditPolicyKey) },
		"key-alias":     func(r *http.Request) { r.Header.Set("IdempotencyKey", auditPolicyKey) },
		"key-space":     func(r *http.Request) { r.Header.Set("Idempotency-Key", " leading") },
		"key-too-long":  func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("a", 257)) },
		"trailer":       func(r *http.Request) { r.Trailer = http.Header{"X-CSRF-Token": []string{"alternate"}} },
		"get":           func(r *http.Request) { r.Method = http.MethodGet },
		"escaped":       func(r *http.Request) { r.URL.RawPath = "/v1/audit/%65xport" },
		"form":          func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") },
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditExportFixture(t)
			r := auditExportRequest(auditExportJSON)
			change(r)
			w := serveAuditExport(t, auditExportHandler(t, c), r)
			if w.Code < 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatal("malformed transport reached native", w.Code)
			}
		})
	}
}

type auditExportEOFTrailerBody struct {
	*strings.Reader
	request *http.Request
}

func (b *auditExportEOFTrailerBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if errors.Is(err, io.EOF) {
		b.request.Trailer = http.Header{"X-Extra": []string{"late-value"}}
	}
	return n, err
}

func (*auditExportEOFTrailerBody) Close() error { return nil }

func TestAuditExportDetachedHandlerRejectsOriginalRequestTrailersAtEOF(t *testing.T) {
	n, rate, c := auditExportFixture(t)
	r := auditExportRequest(auditExportJSON)
	r.Body = &auditExportEOFTrailerBody{Reader: strings.NewReader(auditExportJSON), request: r}
	w := serveAuditExport(t, auditExportHandler(t, c), r)
	if len(r.Trailer) == 0 {
		t.Fatal("body did not assign the original request trailers at EOF")
	}
	if w.Code != http.StatusBadRequest || n.calls != 0 || rate.calls != 0 || w.Header().Get("X-Audit-ID") != "" {
		t.Fatal("late original-request trailers reached native export", w.Code)
	}
}

func TestAuditExportRejectsMalformedJSONBeforeNative(t *testing.T) {
	for name, body := range map[string]string{
		"null": `null`, "empty": `{}`,
		"unknown":          strings.TrimSuffix(auditExportJSON, "}") + `,"tenantID":"other"}`,
		"duplicate":        strings.TrimSuffix(auditExportJSON, "}") + `,"format":"csv"}`,
		"case":             strings.Replace(auditExportJSON, "investigationId", "InvestigationId", 1),
		"id-blank":         strings.Replace(auditExportJSON, "Case-17", "", 1),
		"id-long":          strings.Replace(auditExportJSON, "Case-17", strings.Repeat("a", 129), 1),
		"digest-zero":      strings.Replace(auditExportJSON, strings.Repeat("01", 32), strings.Repeat("0", 64), 1),
		"digest-uppercase": strings.Replace(auditExportJSON, strings.Repeat("01", 32), strings.Repeat("AB", 32), 1),
		"format":           strings.Replace(auditExportJSON, `"jsonl"`, `"json"`, 1),
		"records-zero":     strings.Replace(auditExportJSON, `"maximumRecords":10000`, `"maximumRecords":0`, 1),
		"records-too-many": strings.Replace(auditExportJSON, `"maximumRecords":10000`, `"maximumRecords":10001`, 1),
		"records-fraction": strings.Replace(auditExportJSON, `"maximumRecords":10000`, `"maximumRecords":1.0`, 1),
		"bytes-zero":       strings.Replace(auditExportJSON, `"maximumBytes":67108864`, `"maximumBytes":0`, 1),
		"bytes-too-many":   strings.Replace(auditExportJSON, `"maximumBytes":67108864`, `"maximumBytes":67108865`, 1),
		"bytes-exponent":   strings.Replace(auditExportJSON, `"maximumBytes":67108864`, `"maximumBytes":1e3`, 1),
		"reason":           strings.Replace(auditExportJSON, "case_review", "unregistered reason", 1),
		"cursor-null":      strings.Replace(auditExportJSON, `"opaque.cursor"`, `null`, 1),
		"cursor-long":      strings.Replace(auditExportJSON, "opaque.cursor", strings.Repeat("a", 1025), 1),
		"cursor-control":   strings.Replace(auditExportJSON, "opaque.cursor", `opaque\nvalue`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditExportFixture(t)
			w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(body))
			if w.Code != 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatal("malformed JSON reached native", w.Code)
			}
		})
	}
}

func TestAuditExportWithholdsFailedAdmissionAndClosesResult(t *testing.T) {
	for _, tc := range []struct {
		name       string
		admissions int
		retry      time.Duration
		err        error
		status     int
		hint       string
	}{
		{"missing", 0, 0, nil, 503, ""}, {"duplicate", 2, 0, nil, 503, ""},
		{"limited", 1, time.Second, identityhttp.ErrRateLimited, 429, "1"},
		{"bad-hint", 1, 1500 * time.Millisecond, identityhttp.ErrRateLimited, 503, ""},
		{"unexpected-hint", 1, time.Second, nil, 503, ""},
		{"unavailable", 1, 0, errors.New("private diagnostic"), 503, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := auditExportFixture(t)
			n.admissions, n.ignoreAdmission = tc.admissions, true
			rate.retry, rate.err = tc.retry, tc.err
			w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(auditExportJSON))
			if w.Code != tc.status || rate.calls > 1 || !n.body.closed || w.Header().Get("Retry-After") != tc.hint || w.Header().Get("X-Audit-ID") != "" {
				t.Fatal("invalid admission disclosed export", w.Code)
			}
		})
	}
	for name, bounded := range map[string]func(context.Context) context.Context{"nil": func(context.Context) context.Context { return nil }, "unbounded": func(context.Context) context.Context { return context.Background() }, "cancelled": func(ctx context.Context) context.Context {
		child, cancel := context.WithCancel(ctx)
		cancel()
		return child
	}} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditExportFixture(t)
			n.bounded, n.ignoreAdmission = bounded, true
			w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(auditExportJSON))
			if w.Code != 503 || rate.calls != 0 || !n.body.closed {
				t.Fatal("unbounded admission released stream")
			}
		})
	}
}

func TestAuditExportValidatesResultAndClosesOnNativeFailure(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.AuditExportResult){
		"nil":              func(r *sessionhttp.AuditExportResult) { r.Stream = nil },
		"zero-length":      func(r *sessionhttp.AuditExportResult) { r.ContentLength = 0 },
		"large-length":     func(r *sessionhttp.AuditExportResult) { r.ContentLength = 67108865 },
		"no-digest":        func(r *sessionhttp.AuditExportResult) { r.ContentDigest = [32]byte{} },
		"no-audit":         func(r *sessionhttp.AuditExportResult) { r.AuditID = "" },
		"header-injection": func(r *sessionhttp.AuditExportResult) { r.ContinuationCursor = "cursor\r\nSet-Cookie: x" },
	} {
		t.Run(name, func(t *testing.T) {
			n, _, c := auditExportFixture(t)
			n.change = change
			w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(auditExportJSON))
			if w.Code != 503 || w.Header().Get("X-Audit-ID") != "" || name != "nil" && !n.body.closed {
				t.Fatal("invalid result disclosed stream", w.Code)
			}
		})
	}
	t.Run("native-error", func(t *testing.T) {
		n, _, c := auditExportFixture(t)
		n.err = identity.UnknownCommitError{CommandID: adminStatusCommand}
		w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(auditExportJSON))
		if w.Code != 503 || !n.body.closed || n.body.read != 0 || strings.Contains(w.Body.String(), adminStatusCommand) {
			t.Fatal("native failure leaked or retained stream")
		}
	})
	t.Run("native-denial-before-admission", func(t *testing.T) {
		n, rate, c := auditExportFixture(t)
		n.admissions, n.err = 0, identity.ForbiddenError{}
		w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(auditExportJSON))
		if w.Code != 403 || rate.calls != 0 || !n.body.closed {
			t.Fatal("native denial was charged or lost stream ownership")
		}
	})
}

func TestAuditExportBoundsCopyAndClosesTruncatedStream(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		declared      uint64
	}{
		{"bounded", auditExportContent + "DO NOT COPY", uint64(len(auditExportContent))},
		{"short", "x", uint64(len(auditExportContent))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, _, c := auditExportFixture(t)
			n.body.Reader = strings.NewReader(tc.content)
			n.change = func(r *sessionhttp.AuditExportResult) { r.ContentLength = tc.declared }
			w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(auditExportJSON))
			if w.Code != 200 || !n.body.closed || uint64(n.body.read) > tc.declared || strings.Contains(w.Body.String(), "DO NOT COPY") || strings.Contains(w.Body.String(), `"error"`) {
				t.Fatal("stream was overread, framed or left open")
			}
		})
	}
}

type auditExportFailingWriter struct {
	header http.Header
	writes int
}

func (w *auditExportFailingWriter) Header() http.Header { return w.header }
func (*auditExportFailingWriter) WriteHeader(int)       {}
func (w *auditExportFailingWriter) Write([]byte) (int, error) {
	w.writes++
	return 0, io.ErrClosedPipe
}

func TestAuditExportClosesStreamOnWriterFailure(t *testing.T) {
	n, _, c := auditExportFixture(t)
	w := &auditExportFailingWriter{header: make(http.Header)}
	auditExportHandler(t, c).ServeHTTP(w, auditExportRequest(auditExportJSON))
	if !n.body.closed || w.writes != 1 {
		t.Fatal("writer failure retained stream or appended an error document")
	}
}

func TestAuditExportOptionalCursorAndRequestBounds(t *testing.T) {
	for name, body := range map[string]string{
		"omitted": strings.Replace(auditExportJSON, `,"cursor":"opaque.cursor"`, "", 1),
		"empty":   strings.Replace(auditExportJSON, `"opaque.cursor"`, `""`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			n, _, c := auditExportFixture(t)
			w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(body))
			if w.Code != 200 || n.input.Cursor != "" {
				t.Fatal("optional initial cursor was rejected")
			}
		})
	}
	t.Run("request-byte-ceiling", func(t *testing.T) {
		n, _, c := auditExportFixture(t)
		body := strings.Replace(auditExportJSON, `"maximumBytes":67108864`, `"maximumBytes":1`, 1)
		w := serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(body))
		if w.Code != 503 || !n.body.closed || n.body.read != 0 {
			t.Fatal("native stream exceeded requested byte ceiling")
		}
	})
	for _, size := range []int{1, 256} {
		t.Run("key-"+strconv.Itoa(size), func(t *testing.T) {
			n, _, c := auditExportFixture(t)
			r := auditExportRequest(auditExportJSON)
			r.Header.Set("Idempotency-Key", strings.Repeat("a", size))
			w := serveAuditExport(t, auditExportHandler(t, c), r)
			if w.Code != 200 || n.calls != 1 {
				t.Fatal("valid request-key boundary was rejected")
			}
		})
	}
}

func TestAuditExportWireDocumentsStrictBodyAndStream(t *testing.T) {
	_, _, c := auditExportFixture(t)
	op, err := sessionhttp.NewAuditExportOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	f, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	_, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{f}})
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if json.Unmarshal(doc.JSON(), &document) != nil {
		t.Fatal("invalid document")
	}
	operation := document["paths"].(map[string]any)["/v1/audit/export"].(map[string]any)["post"].(map[string]any)
	request := operation["requestBody"].(map[string]any)["content"].(map[string]any)["application/json"].(map[string]any)["schema"].(map[string]any)
	response := operation["responses"].(map[string]any)["200"].(map[string]any)
	content := response["content"].(map[string]any)
	if request["additionalProperties"] != false || len(request["properties"].(map[string]any)) != 7 || content["application/x-ndjson"] == nil || content["text/csv"] == nil || content["application/json"] != nil {
		t.Fatal("wire schema invents JSON framing or accepts unknown input")
	}
}

func TestAuditExportInputRedactsCustody(t *testing.T) {
	n, _, c := auditExportFixture(t)
	serveAuditExport(t, auditExportHandler(t, c), auditExportRequest(auditExportJSON))
	if fmt.Sprintf("%+v", n.input) != "sessionhttp.AuditExportInput(redacted)" {
		t.Fatal("input leaked through formatting")
	}
	if _, err := json.Marshal(n.input); !errors.Is(err, session.ErrSecretSerialization) {
		t.Fatal("input serialized")
	}
}
