package sessionhttp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
)

// The transport fixture supplies the subject and original read cutoff. Native
// authorization has separate tests.
type m38SelfListOwner struct {
	calls    int
	input    session.ListRequest
	result   session.AdmittedListResult
	returned func()
}

func (p *m38SelfListOwner) ListWithAdmission(ctx context.Context, in session.ListRequest, admit func(context.Context, identity.UserID) error) (session.AdmittedListResult, error) {
	p.calls++
	p.input = in
	if _, bounded := ctx.Deadline(); !bounded {
		return session.AdmittedListResult{}, identityhttp.ErrUnavailable
	}
	if err := admit(ctx, "user-a"); err != nil {
		return session.AdmittedListResult{}, err
	}
	if p.returned != nil {
		p.returned()
	}
	return p.result, nil
}

func m38SelfListConfig(t *testing.T) (*fixture, *m38SelfListOwner, sessionhttp.SelfSessionListConfig) {
	t.Helper()
	f := newFixture(t, session.CredentialCookie)
	now := f.config.Now()
	cookie, err := f.config.Cookie.DeletionAttributes()
	if err != nil {
		t.Fatal(err)
	}
	p := &m38SelfListOwner{result: session.AdmittedListResult{
		ListResult: session.ListResult{Sessions: []session.Device{{
			SessionID: "session-a", Label: "<browser>", LastSeenAt: now.Add(-time.Minute),
			ExpiresAt: now.Add(time.Hour), Current: true, Inactive: false,
		}}}, AdmissionExpiresAt: now.Add(time.Second),
	}}
	c := sessionhttp.SelfSessionListConfig{Network: f.config.Network, OriginalCookieName: cookie.Name,
		Native: p, Rate: f.config.Rate, Now: f.config.Now, MaximumDuration: time.Second}
	return f, p, c
}

func m38SelfListHandler(t *testing.T, c sessionhttp.SelfSessionListConfig) http.Handler {
	t.Helper()
	op, err := sessionhttp.NewSelfSessionListOperation(c)
	if err != nil {
		t.Fatal(err)
	}
	if op.Record.OperationID != "identity.session.list" || op.Route.Path != "/v1/session/list" ||
		op.Route.Method != http.MethodGet || op.Record.RatePolicy != "rate.safe" ||
		op.Record.CSRFOrigin.Mode != identityhttp.CSRFNone || op.Record.Idempotency != "read" {
		t.Fatal("self list changed the canonical ordinary-browser read contract")
	}
	return op.Handler
}

func m38SelfListRequest(f *fixture, query string) *http.Request {
	r := request(f, true)
	r.URL.Path, r.URL.RawQuery = "/v1/session/list", query
	r.RequestURI = r.URL.RequestURI()
	return r
}

func m38SelfListServe(t *testing.T, f *fixture, h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" ||
		len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("self list changed cookie custody or read privacy")
	}
	if strings.Contains(w.Body.String(), f.wire) {
		t.Fatal("self list disclosed the original credential")
	}
	return w
}

func TestM38SelfListCanonicalCookieQueryAndExactSafeProjection(t *testing.T) {
	f, p, c := m38SelfListConfig(t)
	previous := base64.RawURLEncoding.EncodeToString(append(append([]byte{1}, make([]byte, 32)...), []byte("session-0")...))
	cursor := base64.RawURLEncoding.EncodeToString(append(append([]byte{1}, make([]byte, 32)...), []byte("session-a")...))
	p.result.NextCursor = cursor
	h := m38SelfListHandler(t, c)
	if p.calls != 0 {
		t.Fatal("construction performed native work")
	}
	w := m38SelfListServe(t, f, h, m38SelfListRequest(f, "limit=1&cursor="+url.QueryEscape(previous)+"&includeInactive=true"))
	if w.Code != http.StatusOK || p.calls != 1 || p.input.TenantID != "tenant-a" ||
		p.input.Credential.Kind() != session.CredentialCookie || p.input.Limit != 1 ||
		p.input.Cursor != previous || !p.input.IncludeInactive || p.input.CorrelationID == "" {
		t.Fatalf("canonical cookie read lost bounded native input: status=%d", w.Code)
	}
	var got map[string]any
	d := p.result.Sessions[0]
	want := map[string]any{"sessions": []any{map[string]any{
		"sessionID": d.SessionID, "label": d.Label, "lastSeenAt": d.LastSeenAt.Format(time.RFC3339Nano),
		"expiresAt": d.ExpiresAt.Format(time.RFC3339Nano), "current": true, "inactive": false,
	}}, "nextCursor": cursor}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("self list did not serialize only the explicit safe display page")
	}
}

func TestM38SelfListRetainsCursorAcrossFilteredEmptyPage(t *testing.T) {
	f, p, c := m38SelfListConfig(t)
	p.result.Sessions = []session.Device{}
	p.result.NextCursor = base64.RawURLEncoding.EncodeToString(append(append([]byte{1}, make([]byte, 32)...), []byte("session-b")...))
	w := m38SelfListServe(t, f, m38SelfListHandler(t, c), m38SelfListRequest(f, "limit=1"))
	var got struct {
		Sessions   []json.RawMessage `json:"sessions"`
		NextCursor string            `json:"nextCursor"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Sessions == nil || len(got.Sessions) != 0 || got.NextCursor != p.result.NextCursor {
		t.Fatal("an empty filtered page lost its native continuation", w.Code)
	}
}

func TestM38SelfListRejectsUntrustedQueryAndEnvelopeBeforeNative(t *testing.T) {
	for _, query := range []string{
		"", "limit=0", "limit=101", "limit=01", "limit=1&limit=2", "limit=1&cursor=a&cursor=b",
		"limit=1&cursor=" + strings.Repeat("x", 217), "limit=1&includeInactive=", "limit=1&includeInactive=1", "limit=1&includeInactive=TRUE",
		"limit=1&includeInactive=true&includeInactive=false", "limit=1&tenantID=other", "limit=1&userID=other",
		"limit=1&actorID=other", "limit=1&targetSubjectID=other", "limit=1&unknown=1", "limit=1&%zz=1",
	} {
		t.Run(query, func(t *testing.T) {
			f, p, c := m38SelfListConfig(t)
			w := m38SelfListServe(t, f, m38SelfListHandler(t, c), m38SelfListRequest(f, query))
			if w.Code != http.StatusBadRequest || p.calls != 0 {
				t.Fatalf("invalid query reached native: status=%d", w.Code)
			}
		})
	}
	for name, mutate := range map[string]func(*http.Request){
		"bearer-with-cookie": func(r *http.Request) { r.Header.Set("Authorization", "Bearer unused") },
		"bearer-only":        func(r *http.Request) { r.Header.Del("Cookie"); r.Header.Set("Authorization", "Bearer unused") },
		"body":               func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("x")); r.ContentLength = 1 },
		"duplicate-cookie":   func(r *http.Request) { r.Header.Add("Cookie", r.Header.Get("Cookie")) },
		"missing-original":   func(r *http.Request) { r.Header.Del("Cookie") },
		"csrf":               func(r *http.Request) { r.Header.Set("X-CSRF-Token", "unused") },
		"idempotency":        func(r *http.Request) { r.Header.Set("Idempotency-Key", "unused") },
		"plaintext":          func(r *http.Request) { r.TLS = nil },
		"unmapped-host":      func(r *http.Request) { r.Host = "other.example" },
	} {
		t.Run(name, func(t *testing.T) {
			f, p, c := m38SelfListConfig(t)
			r := m38SelfListRequest(f, "limit=1")
			mutate(r)
			w := m38SelfListServe(t, f, m38SelfListHandler(t, c), r)
			if w.Code < 400 || p.calls != 0 || strings.Contains(w.Body.String(), "sessions") {
				t.Fatalf("untrusted envelope reached native or disclosed a page: status=%d", w.Code)
			}
		})
	}
}

func TestM38SelfListChargesVerifiedSubjectInExistingSafeRateBudget(t *testing.T) {
	f, p, c := m38SelfListConfig(t)
	network, err := identityhttp.NewNetworkResolver(c.Network)
	if err != nil {
		t.Fatal(err)
	}
	// Spread the pre-existing subject debits across IPs, so this route can be
	// denied only by user-a's shared subject quota, not an exhausted IP bucket.
	for i := 0; i < 300; i++ {
		r := request(f, true)
		r.RemoteAddr = fmt.Sprintf("198.18.%d.%d:443", i/200, i%200+1)
		facts, err := network.Resolve(r)
		if err != nil {
			t.Fatal(err)
		}
		if out, err := c.Rate.Admit(t.Context(), facts, "identity.session.get", "user-a"); err != nil || !out.Allowed {
			t.Fatal("could not establish the existing shared subject budget")
		}
	}
	w := m38SelfListServe(t, f, m38SelfListHandler(t, c), m38SelfListRequest(f, "limit=1&includeInactive=false"))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" ||
		p.calls != 1 || p.input.IncludeInactive || strings.Contains(w.Body.String(), "sessions") {
		t.Fatal("self list bypassed the verified subject's existing safe-rate budget", w.Code)
	}
}

func TestM38SelfListExclusiveOriginalDeadlineNeverDisclosesPage(t *testing.T) {
	for _, boundary := range []string{"live", "expired-at-native-return", "expires-before-write-commit"} {
		t.Run(boundary, func(t *testing.T) {
			f, p, c := m38SelfListConfig(t)
			now, cutoff := c.Now(), p.result.AdmissionExpiresAt
			returned, samples := false, 0
			p.returned = func() { returned = true }
			c.Now = func() time.Time {
				if returned {
					samples++
					if boundary == "expired-at-native-return" || boundary == "expires-before-write-commit" && samples >= 2 {
						return cutoff
					}
					return cutoff.Add(-time.Nanosecond)
				}
				return now
			}
			w := m38SelfListServe(t, f, m38SelfListHandler(t, c), m38SelfListRequest(f, "limit=1"))
			if boundary == "live" {
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"sessionID":"session-a"`) {
					t.Fatal("a page immediately before original expiry was refused", w.Code)
				}
				return
			}
			if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "session-a") ||
				strings.Contains(w.Body.String(), "sessions") || strings.Contains(w.Body.String(), "browser") {
				t.Fatal("expired original admission disclosed protected page bytes", w.Code)
			}
		})
	}
}

func FuzzSelfSessionListBoundedQuery(f *testing.F) {
	for _, seed := range []string{"limit=1", "limit=100&includeInactive=true", "limit=01", "limit=1&cursor=bad", "limit=1&userID=x", "%zz"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 1024 {
			return
		}
		fixture, owner, config := m38SelfListConfig(t)
		w := m38SelfListServe(t, fixture, m38SelfListHandler(t, config), m38SelfListRequest(fixture, raw))
		if owner.calls == 0 {
			if w.Code < 400 {
				t.Fatal("an unadmitted request returned a page")
			}
			return
		}
		query, err := url.ParseQuery(raw)
		limit, parseErr := strconv.Atoi(query.Get("limit"))
		if owner.calls != 1 || err != nil || parseErr != nil || limit < 1 || limit > 100 || strconv.Itoa(limit) != query.Get("limit") || uint16(limit) != owner.input.Limit {
			t.Fatal("unbounded or malformed query reached the native owner")
		}
		for name, values := range query {
			if len(values) != 1 || name != "limit" && name != "cursor" && name != "includeInactive" {
				t.Fatal("duplicate or unowned query field reached native")
			}
		}
		if values, selected := query["includeInactive"]; selected && values[0] != "true" && values[0] != "false" {
			t.Fatal("noncanonical inactive filter reached native")
		}
	})
}
