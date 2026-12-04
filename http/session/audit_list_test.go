package sessionhttp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

const auditListQuery = "from=2026-11-03T12:00:00.123456789Z&to=2026-12-04T12:00:00.123456789Z&limit=2"

type auditListNative struct {
	input             sessionhttp.AuditListInput
	calls, admissions int
	actor             identity.UserID
	err               error
	ignoreAdmission   bool
	bounded           func(context.Context) (context.Context, context.CancelFunc)
	change            func(*sessionhttp.AuditListResult)
}

func (n *auditListNative) AuditListWithAdmission(ctx context.Context, input sessionhttp.AuditListInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditListResult, error) {
	n.calls++
	n.input = input
	bounded := ctx
	if n.bounded != nil {
		var cancel context.CancelFunc
		bounded, cancel = n.bounded(ctx)
		if cancel != nil {
			defer cancel()
		}
	}
	for range n.admissions {
		if err := admit(bounded, n.actor); err != nil && !n.ignoreAdmission {
			return sessionhttp.AuditListResult{}, err
		}
	}
	out := sessionhttp.AuditListResult{Records: []sessionhttp.AuditGetRecord{{
		RecordID: "record-a", TenantID: input.TenantID, EventType: "identity.session.create",
		OccurredAt: time.Date(2026, 12, 4, 13, 0, 0, 123456789, time.UTC),
		Fields:     []sessionhttp.AuditGetField{{Name: "actor.id", Redacted: true}, {Name: "subject.id", Value: "permitted-subject"}},
	}}, NextCursor: "opaque_next-1"}
	if n.change != nil {
		n.change(&out)
	}
	return out, n.err
}

type auditListRate struct {
	configured bool
	calls      int
	facts      identityhttp.NetworkFacts
	actor      identity.UserID
	retry      time.Duration
	err        error
}

func (r *auditListRate) Configured() bool { return r != nil && r.configured }
func (r *auditListRate) AdmitAuditList(ctx context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	r.calls++
	r.facts, r.actor = facts, actor
	if _, bounded := ctx.Deadline(); !bounded {
		return 0, errors.New("private unbounded diagnostic")
	}
	return r.retry, r.err
}

func auditListFixture(t testing.TB) (*auditListNative, *auditListRate, sessionhttp.AuditListConfig) {
	t.Helper()
	_, _, point := auditGetFixture(t)
	point.Network.Limits.MaximumURLBytes = 8192
	n, rate := &auditListNative{admissions: 1, actor: "authenticated-investigator"}, &auditListRate{configured: true}
	return n, rate, sessionhttp.AuditListConfig{Network: point.Network, OriginalCookieName: point.OriginalCookieName, Native: n, Rate: rate, MaximumDuration: time.Second}
}

func auditListRequest(query string) *http.Request {
	r := auditGetRequest(query)
	r.URL.Path = "/v1/audit/list"
	r.RequestURI = r.URL.RequestURI()
	return r
}

func auditListOperation(t testing.TB, c sessionhttp.AuditListConfig) identityhttp.OperationDescriptor {
	t.Helper()
	op, err := sessionhttp.NewAuditListOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func TestAuditListCanonicalAdmissionAndSafePage(t *testing.T) {
	n, rate, c := auditListFixture(t)
	const nativeCursor = "alc2.opaque_next-1"
	n.change = func(out *sessionhttp.AuditListResult) { out.NextCursor = nativeCursor }
	op := auditListOperation(t, c)
	w := serveAuditGet(t, op.Handler, auditListRequest(auditListQuery+"&cursor=opaque_previous-0"))
	if w.Code != 200 || n.calls != 1 || rate.calls != 1 || n.input.TenantID != "tenant-a" || n.input.Limit != 2 || n.input.Cursor != "opaque_previous-0" || n.input.Bearer.Token() == "" {
		t.Fatalf("original-cookie bounded list failed: status=%d", w.Code)
	}
	if n.input.From.Format(time.RFC3339Nano) != "2026-11-03T12:00:00.123456789Z" || n.input.To.Sub(n.input.From) != 31*24*time.Hour || rate.actor != "authenticated-investigator" || !rate.facts.Valid() || rate.facts.TenantID() != "tenant-a" {
		t.Fatal("range precision or native-derived quota custody changed")
	}
	var result sessionhttp.AuditListResult
	if json.Unmarshal(w.Body.Bytes(), &result) != nil || len(result.Records) != 1 || result.Records[0].TenantID != "tenant-a" || result.NextCursor != nativeCursor || !result.Records[0].OccurredAt.After(n.input.To) {
		t.Fatal("safe list lost metadata or incorrectly constrained event occurrence to recorded-time range")
	}
	next := serveAuditGet(t, op.Handler, auditListRequest(auditListQuery+"&cursor="+result.NextCursor))
	if next.Code != http.StatusOK || n.input.Cursor != nativeCursor || n.calls != 2 || rate.calls != 2 {
		t.Fatalf("versioned native cursor did not round-trip: status=%d", next.Code)
	}
	if strings.Contains(fmt.Sprintf("%+v", n.input), n.input.Bearer.Token()) || strings.Contains(fmt.Sprintf("%+v", n.input), n.input.Cursor) {
		t.Fatal("input formatting disclosed custody or cursor")
	}
	if _, err := json.Marshal(n.input); err == nil {
		t.Fatal("list input serialized original custody")
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	_, doc, err := identityhttp.NewDocumentedHandler(context.Background(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	ops := doc.Operations()
	if len(ops) != 1 || ops[0].Record.OperationID != "identity.audit.list" || ops[0].Record.RatePolicy != "rate.admin" || ops[0].Record.CSRFOrigin.Mode != identityhttp.CSRFNone || ops[0].Record.Idempotency != "read" {
		t.Fatal("selected list lost canonical policy")
	}
	parsed, err := openapi.ParseJSON(context.Background(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", "/v1/audit/list", "get", "responses", "200", "content", "application/json", "schema"} {
		var ok bool
		node, ok = node.Lookup(key)
		if !ok {
			t.Fatal("missing closed public list schema")
		}
	}
	for name, payload := range map[string][]byte{
		"valid":            w.Body.Bytes(),
		"empty":            []byte(`{"records":[],"nextCursor":""}`),
		"null":             []byte(`{"records":null,"nextCursor":""}`),
		"extra-payload":    bytes.Replace(w.Body.Bytes(), []byte(`"recordID":`), []byte(`"payload":{},"recordID":`), 1),
		"redacted-content": bytes.Replace(w.Body.Bytes(), []byte(`"value":"","redacted":true`), []byte(`"value":"hidden","redacted":true`), 1),
		"unsafe-cursor":    bytes.Replace(w.Body.Bytes(), []byte(nativeCursor), []byte(`not/url/safe`), 1),
	} {
		t.Run(name, func(t *testing.T) {
			instance, err := parse.JSON(context.Background(), bytes.NewReader(payload), parse.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			report, err := validate.SchemaInstance(context.Background(), parsed, node, instance, validate.InstanceOptions{Direction: validate.DirectionResponse})
			if err != nil || report.Valid() != (name == "valid" || name == "empty") {
				t.Fatalf("closed schema validity=%v err=%v", report.Valid(), err)
			}
		})
	}
}

func TestAuditListRejectsInvalidQueryBeforeOwners(t *testing.T) {
	for name, query := range map[string]string{
		"missing": "", "unknown": auditListQuery + "&tenantID=other", "actor": auditListQuery + "&actorID=other",
		"duplicate": auditListQuery + "&limit=2", "case-alias": auditListQuery + "&Limit=2", "case-only": strings.Replace(auditListQuery, "from=", "From=", 1),
		"csrf": auditListQuery + "&csrf_token=unused", "key": auditListQuery + "&Idempotency-Key=unused",
		"empty-cursor": auditListQuery + "&cursor=", "cursor-alias": auditListQuery + "&Cursor=opaque", "duplicate-cursor": auditListQuery + "&cursor=a&cursor=b",
		"cursor-slash": auditListQuery + "&cursor=not%2Fsafe", "cursor-padding": auditListQuery + "&cursor=bad%3D", "cursor-long": auditListQuery + "&cursor=" + strings.Repeat("a", 1025),
		"zero-limit": strings.Replace(auditListQuery, "limit=2", "limit=0", 1), "limit-large": strings.Replace(auditListQuery, "limit=2", "limit=501", 1),
		"limit-zero-prefix": strings.Replace(auditListQuery, "limit=2", "limit=02", 1), "limit-sign": strings.Replace(auditListQuery, "limit=2", "limit=%2b2", 1),
		"limit-fraction": strings.Replace(auditListQuery, "limit=2", "limit=2.0", 1), "limit-exponent": strings.Replace(auditListQuery, "limit=2", "limit=2e0", 1),
		"range-extra-nanosecond": strings.Replace(auditListQuery, "to=2026-12-04T12:00:00.123456789Z", "to=2026-12-04T12:00:00.123456790Z", 1),
		"range-reversed":         "from=2026-12-04T12:00:00Z&to=2026-11-03T12:00:00Z&limit=2",
		"zero-time":              "from=0001-01-01T00:00:00Z&to=0001-01-01T00:00:01Z&limit=2",
		"offset":                 strings.Replace(auditListQuery, "123456789Z", "123456789%2b00:00", 1),
		"fraction-long":          strings.Replace(auditListQuery, "123456789Z", "1234567890Z", 1),
		"fraction-comma":         strings.Replace(auditListQuery, ".123456789Z", ",123456789Z", 1),
		"trailing":               auditListQuery + "&", "bad-percent": auditListQuery + "&cursor=%", "bad-utf8": auditListQuery + "&cursor=%ff",
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditListFixture(t)
			if w := serveAuditGet(t, auditListOperation(t, c).Handler, auditListRequest(query)); w.Code != 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("invalid range/query reached owner: %d", w.Code)
			}
		})
	}
}

func TestAuditListAllowsInclusiveSingleInstantAndEmptyPage(t *testing.T) {
	n, _, c := auditListFixture(t)
	n.change = func(out *sessionhttp.AuditListResult) {
		out.Records, out.NextCursor = []sessionhttp.AuditGetRecord{}, ""
	}
	w := serveAuditGet(t, auditListOperation(t, c).Handler, auditListRequest("from=2026-12-04T12:00:00Z&to=2026-12-04T12:00:00Z&limit=500"))
	if w.Code != 200 || !n.input.From.Equal(n.input.To) || n.input.Limit != 500 || !strings.Contains(w.Body.String(), `"records":[]`) {
		t.Fatalf("inclusive single-instant empty page rejected: %d", w.Code)
	}
}

func TestAuditListPreservesMaximumOpaqueCursor(t *testing.T) {
	n, _, c := auditListFixture(t)
	cursor := strings.Repeat("a", 1024)
	w := serveAuditGet(t, auditListOperation(t, c).Handler, auditListRequest(auditListQuery+"&cursor="+cursor))
	if w.Code != 200 || n.input.Cursor != cursor {
		t.Fatalf("valid maximum opaque cursor changed or rejected: %d", w.Code)
	}
}

func TestAuditListInvalidConfigurationFailsClosed(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.AuditListConfig){
		"nil-native":     func(c *sessionhttp.AuditListConfig) { c.Native = (*auditListNative)(nil) },
		"nil-rate":       func(c *sessionhttp.AuditListConfig) { c.Rate = (*auditListRate)(nil) },
		"unconfigured":   func(c *sessionhttp.AuditListConfig) { c.Rate = &auditListRate{} },
		"unbounded":      func(c *sessionhttp.AuditListConfig) { c.MaximumDuration = 0 },
		"duration-large": func(c *sessionhttp.AuditListConfig) { c.MaximumDuration = 31 * time.Second },
		"ordinary-name":  func(c *sessionhttp.AuditListConfig) { c.OriginalCookieName = "session" },
		"impersonation":  func(c *sessionhttp.AuditListConfig) { c.OriginalCookieName = "__Host-identity_impersonation" },
		"account-slot":   func(c *sessionhttp.AuditListConfig) { c.OriginalCookieName = "__Host-identity-account-slot-1" },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, c := auditListFixture(t)
			change(&c)
			if _, err := sessionhttp.NewAuditListOperation(c); err == nil {
				t.Fatal("invalid custody or owner accepted")
			}
		})
	}
}

func TestAuditListRejectsUntrustedEnvelopeBeforeOwners(t *testing.T) {
	for name, change := range map[string]func(*http.Request){
		"body":                func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("x")); r.ContentLength = 1 },
		"http1-stream":        func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("")) },
		"unknown-length":      func(r *http.Request) { r.ContentLength = -1 },
		"transfer":            func(r *http.Request) { r.TransferEncoding = []string{"chunked"} },
		"trailer":             func(r *http.Request) { r.Trailer = http.Header{"X-Actor": {"other"}} },
		"authorization":       func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"proxy-authorization": func(r *http.Request) { r.Header.Set("Proxy-Authorization", "Bearer unused") },
		"key":                 func(r *http.Request) { r.Header["Idempotency-Key"] = []string{""} },
		"csrf":                func(r *http.Request) { r.Header.Set("X-CSRF-Token", "unused") },
		"csrf-cookie":         func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "csrf_token", Value: "unused"}) },
		"key-cookie":          func(r *http.Request) { r.AddCookie(&http.Cookie{Name: "Idempotency-Key", Value: "unused"}) },
		"duplicate-cookie":    func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) },
		"absent-cookie":       func(r *http.Request) { r.Header.Del("Cookie") },
		"http":                func(r *http.Request) { r.TLS = nil }, "unmapped": func(r *http.Request) { r.Host = "other.example" },
		"method":       func(r *http.Request) { r.Method = http.MethodPost },
		"escaped-path": func(r *http.Request) { r.URL.RawPath = "/v1/audit/%6cist" },
	} {
		t.Run(name, func(t *testing.T) {
			n, rate, c := auditListFixture(t)
			r := auditListRequest(auditListQuery)
			change(r)
			if w := serveAuditGet(t, auditListOperation(t, c).Handler, r); w.Code < 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("untrusted list envelope reached owner: %d", w.Code)
			}
		})
	}
}

func TestAuditListAdmissionAndNativeFailuresDoNotDisclosePage(t *testing.T) {
	for _, tc := range []struct {
		name          string
		change        func(*auditListNative, *auditListRate)
		status, calls int
		retry         string
	}{
		{"missing", func(n *auditListNative, _ *auditListRate) { n.admissions = 0 }, 503, 0, ""},
		{"twice", func(n *auditListNative, _ *auditListRate) { n.admissions = 2; n.ignoreAdmission = true }, 503, 1, ""},
		{"no-actor", func(n *auditListNative, _ *auditListRate) { n.actor = "" }, 503, 0, ""},
		{"unbounded", func(n *auditListNative, _ *auditListRate) {
			n.bounded = func(context.Context) (context.Context, context.CancelFunc) { return context.Background(), nil }
		}, 503, 0, ""},
		{"longer-deadline", func(n *auditListNative, _ *auditListRate) {
			n.bounded = func(context.Context) (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), time.Minute)
			}
		}, 503, 0, ""},
		{"cancelled", func(n *auditListNative, _ *auditListRate) {
			n.bounded = func(ctx context.Context) (context.Context, context.CancelFunc) {
				child, cancel := context.WithCancel(ctx)
				cancel()
				return child, nil
			}
		}, 503, 0, ""},
		{"limited", func(_ *auditListNative, r *auditListRate) {
			r.retry, r.err = 3*time.Second, identityhttp.ErrRateLimited
		}, 429, 1, "3"},
		{"ignored-limit", func(n *auditListNative, r *auditListRate) {
			n.ignoreAdmission = true
			r.retry, r.err = time.Second, identityhttp.ErrRateLimited
		}, 429, 1, "1"},
		{"fractional-hint", func(_ *auditListNative, r *auditListRate) {
			r.retry, r.err = 1500*time.Millisecond, identityhttp.ErrRateLimited
		}, 503, 1, ""},
		{"oversized-hint", func(_ *auditListNative, r *auditListRate) {
			r.retry, r.err = 61*time.Second, identityhttp.ErrRateLimited
		}, 503, 1, ""},
		{"success-hint", func(_ *auditListNative, r *auditListRate) { r.retry = time.Second }, 503, 1, ""},
		{"partial-error", func(n *auditListNative, _ *auditListRate) { n.err = errors.New("private backend diagnostic") }, 503, 1, ""},
		{"denied-before-admit", func(n *auditListNative, _ *auditListRate) { n.admissions = 0; n.err = identity.ForbiddenError{} }, 403, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, c := auditListFixture(t)
			tc.change(n, rate)
			w := serveAuditGet(t, auditListOperation(t, c).Handler, auditListRequest(auditListQuery))
			if w.Code != tc.status || rate.calls != tc.calls || w.Header().Get("Retry-After") != tc.retry || strings.Contains(w.Body.String(), "records") || strings.Contains(w.Body.String(), "opaque_next") {
				t.Fatalf("failed list disclosed partial page: status=%d calls=%d", w.Code, rate.calls)
			}
		})
	}
}

func TestAuditListRejectsUnsafeNativePage(t *testing.T) {
	for name, change := range map[string]func(*sessionhttp.AuditListResult){
		"nil-records":      func(r *sessionhttp.AuditListResult) { r.Records = nil },
		"too-many":         func(r *sessionhttp.AuditListResult) { r.Records = append(r.Records, r.Records[0], r.Records[0]) },
		"duplicate-record": func(r *sessionhttp.AuditListResult) { r.Records = append(r.Records, r.Records[0]) },
		"other-tenant":     func(r *sessionhttp.AuditListResult) { r.Records[0].TenantID = "other" },
		"invalid-record":   func(r *sessionhttp.AuditListResult) { r.Records[0].RecordID = "bad id" },
		"empty-event":      func(r *sessionhttp.AuditListResult) { r.Records[0].EventType = "" },
		"zero-occurrence":  func(r *sessionhttp.AuditListResult) { r.Records[0].OccurredAt = time.Time{} },
		"raw-field":        func(r *sessionhttp.AuditListResult) { r.Records[0].Fields[0].Name = "payload" },
		"redacted-content": func(r *sessionhttp.AuditListResult) { r.Records[0].Fields[0].Value = "hidden" },
		"field-too-long":   func(r *sessionhttp.AuditListResult) { r.Records[0].Fields[1].Value = strings.Repeat("x", 1025) },
		"field-nul":        func(r *sessionhttp.AuditListResult) { r.Records[0].Fields[1].Value = "bad\x00value" },
		"field-utf8":       func(r *sessionhttp.AuditListResult) { r.Records[0].Fields[1].Value = string([]byte{255}) },
		"unsafe-cursor":    func(r *sessionhttp.AuditListResult) { r.NextCursor = "bad/cursor" },
		"long-cursor":      func(r *sessionhttp.AuditListResult) { r.NextCursor = strings.Repeat("x", 1025) },
	} {
		t.Run(name, func(t *testing.T) {
			n, _, c := auditListFixture(t)
			n.change = change
			if w := serveAuditGet(t, auditListOperation(t, c).Handler, auditListRequest(auditListQuery)); w.Code != 503 || strings.Contains(w.Body.String(), "records") {
				t.Fatalf("unsafe native page escaped: %d", w.Code)
			}
		})
	}
}

func TestAuditListAcceptsNativeOrderAndCompletedChildContext(t *testing.T) {
	n, _, c := auditListFixture(t)
	n.bounded = func(ctx context.Context) (context.Context, context.CancelFunc) {
		return context.WithTimeout(ctx, 500*time.Millisecond)
	}
	n.change = func(r *sessionhttp.AuditListResult) {
		r.Records = append(r.Records, r.Records[0])
		r.Records[1].RecordID = "record-b"
		r.Records[1].OccurredAt = r.Records[0].OccurredAt.Add(-time.Hour)
	}
	if w := serveAuditGet(t, auditListOperation(t, c).Handler, auditListRequest(auditListQuery)); w.Code != 200 {
		t.Fatalf("transport guessed chronology from OccurredAt or retained cancelled native context: %d", w.Code)
	}
}

func TestAuditListMaximumEscapedNativePageStaysBounded(t *testing.T) {
	n, _, c := auditListFixture(t)
	n.change = func(r *sessionhttp.AuditListResult) {
		record := r.Records[0]
		record.Fields = []sessionhttp.AuditGetField{{Name: "actor.id", Value: strings.Repeat("<", 1024)}, {Name: "subject.id", Value: strings.Repeat("\n", 1024)}}
		r.Records = make([]sessionhttp.AuditGetRecord, 500)
		for i := range r.Records {
			r.Records[i] = record
			r.Records[i].RecordID = identity.AuditID("record-" + strconv.Itoa(i))
		}
	}
	w := serveAuditGet(t, auditListOperation(t, c).Handler, auditListRequest(strings.Replace(auditListQuery, "limit=2", "limit=500", 1)))
	if w.Code != 200 || w.Body.Len() > 8<<20 {
		t.Fatalf("maximum safe escaped page rejected or exceeded response ceiling: status=%d bytes=%d", w.Code, w.Body.Len())
	}
}

func FuzzAuditListQuery(f *testing.F) {
	for _, query := range []string{auditListQuery, auditListQuery + "&cursor=alc2.opaque_1", auditListQuery + "&limit=1", auditListQuery + "&cursor=%", "from=%00", auditListQuery + "&cursor="} {
		f.Add(query)
	}
	f.Fuzz(func(t *testing.T, query string) {
		if len(query) > 2048 {
			return
		}
		n, rate, c := auditListFixture(t)
		w := serveAuditGet(t, auditListOperation(t, c).Handler, auditListRequest(query))
		if w.Code != 200 {
			if w.Code != 400 || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("rejected query reached owner or failed classification: %d", w.Code)
			}
			return
		}
		parsed, err := url.ParseQuery(query)
		if err != nil || len(parsed) < 3 || len(parsed) > 4 || n.calls != 1 || rate.calls != 1 || n.input.Limit == 0 || n.input.Limit > 500 || n.input.From.After(n.input.To) || n.input.To.Sub(n.input.From) > 31*24*time.Hour || parsed.Get("cursor") != n.input.Cursor {
			t.Fatal("accepted query lost exact bounded input")
		}
	})
}
