package sessionhttp_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	openapi "github.com/faustbrian/go-openapi/v2"
	"github.com/faustbrian/go-openapi/v2/parse"
	"github.com/faustbrian/go-openapi/v2/validate"
)

type auditSearchTransportNative struct {
	input      sessionhttp.AuditSearchInput
	calls      int
	admissions int
	change     func(*sessionhttp.AuditSearchResult)
	mutate     func(*sessionhttp.AuditSearchInput)
}

func (n *auditSearchTransportNative) AuditSearchWithAdmission(ctx context.Context, input sessionhttp.AuditSearchInput, admit func(context.Context, identity.UserID) error) (sessionhttp.AuditSearchResult, error) {
	n.input, n.calls = input, n.calls+1
	if n.mutate != nil {
		n.mutate(&input)
	}
	for range n.admissions {
		if err := admit(ctx, "live-investigator"); err != nil {
			return sessionhttp.AuditSearchResult{}, err
		}
	}
	out := sessionhttp.AuditSearchResult{
		Records: []sessionhttp.AuditGetRecord{{
			RecordID: "entry-1", TenantID: input.TenantID, EventType: "identity.session.create",
			OccurredAt: time.Date(2026, 12, 4, 12, 30, 0, 0, time.UTC),
			Fields: []sessionhttp.AuditGetField{
				{Name: "resource.id", Redacted: true}, {Name: "actor.id", Value: "visible-actor"},
			},
		}},
		NextCursor: "alc2.native_next", QueryDigest: [32]byte{0xab},
	}
	if n.change != nil {
		n.change(&out)
	}
	return out, nil
}

type auditSearchTransportRate struct{ auditListRate }

func (s *auditSearchTransportRate) AdmitAuditSearch(ctx context.Context, facts identityhttp.NetworkFacts, actor identity.UserID) (time.Duration, error) {
	return s.AdmitAuditList(ctx, facts, actor)
}

func auditSearchTransportFixture(t *testing.T) (*auditSearchTransportNative, *auditSearchTransportRate, identityhttp.OperationDescriptor) {
	t.Helper()
	_, _, list := auditListFixture(t)
	n := &auditSearchTransportNative{admissions: 1}
	rate := &auditSearchTransportRate{auditListRate{configured: true}}
	op, err := sessionhttp.NewAuditSearchOperation(sessionhttp.AuditSearchConfig{
		Network: list.Network, OriginalCookieName: list.OriginalCookieName, Native: n, Rate: rate, MaximumDuration: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if op.Record.OperationID != "identity.audit.search" || op.Record.RatePolicy != "rate.admin" {
		t.Fatal("search lost canonical rate or operation ownership")
	}
	return n, rate, op
}

func auditSearchTransportQuery() url.Values {
	return url.Values{
		"from": {"2026-12-04T12:00:00Z"}, "to": {"2026-12-04T12:05:00Z"}, "limit": {"1"},
		"eventTypes": {`["identity.session.create"]`}, "actorIDs": {`["actor-É","actor-B"]`},
		"fields": {`["resource.id","actor.id"]`},
	}
}

func auditSearchTransportRequest(query url.Values) *http.Request {
	r := auditGetRequest(query.Encode())
	r.URL.Path = "/v1/audit/search"
	r.RequestURI = r.URL.RequestURI()
	return r
}

func TestAuditSearchHTTPSKeepsRestrictedTransportAndOrderedProjection(t *testing.T) {
	n, rate, op := auditSearchTransportFixture(t)
	query := auditSearchTransportQuery()
	query.Set("cursor", "alc2.previous_example")
	w := serveAuditGet(t, op.Handler, auditSearchTransportRequest(query))
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("unexpected safe search response: status=%d", w.Code)
	}
	if n.input.TenantID != "tenant-a" || n.input.Bearer.Token() == "" || n.input.Cursor != "alc2.previous_example" ||
		!reflect.DeepEqual(n.input.ActorIDs, []string{"actor-É", "actor-B"}) ||
		!reflect.DeepEqual(n.input.Fields, []string{"resource.id", "actor.id"}) {
		t.Fatal("native search did not receive the exact typed request")
	}
	if rate.calls != 1 || rate.actor != "live-investigator" || rate.facts.TenantID() != "tenant-a" {
		t.Fatal("search did not charge the authenticated actor's real tenant exactly once")
	}
	var body struct {
		Records     []sessionhttp.AuditGetRecord `json:"records"`
		NextCursor  string                       `json:"nextCursor"`
		QueryDigest string                       `json:"queryDigest"`
	}
	digest := [32]byte{0xab}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Records) != 1 ||
		body.NextCursor != "alc2.native_next" || body.QueryDigest != hex.EncodeToString(digest[:]) ||
		!reflect.DeepEqual(body.Records[0].Fields, []sessionhttp.AuditGetField{
			{Name: "resource.id", Redacted: true}, {Name: "actor.id", Value: "visible-actor"},
		}) {
		t.Fatal("wire response lost search projection, cursor or digest")
	}
	if _, err := json.Marshal(n.input); err == nil {
		t.Fatal("search input serialized original credential custody")
	}
}

func TestAuditSearchHTTPSRejectsUnauthorizedChannelsBeforeOwners(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request, url.Values)
		status int
	}{
		{"missing cookie", func(r *http.Request, _ url.Values) { r.Header.Del("Cookie") }, 403},
		{"bearer alternative", func(r *http.Request, _ url.Values) { r.Header.Set("Authorization", "Bearer alternate") }, 400},
		{"idempotency", func(r *http.Request, _ url.Values) { r.Header.Set("Idempotency-Key", "ignored") }, 400},
		{"tenant override", func(_ *http.Request, q url.Values) { q.Set("tenantID", "other") }, 400},
		{"repeated parameter", func(_ *http.Request, q url.Values) { q.Add("actorIDs", `["other"]`) }, 400},
		{"malformed Unicode", func(_ *http.Request, q url.Values) { q.Set("actorIDs", `["\uD800"]`) }, 400},
		{"body", func(r *http.Request, _ url.Values) { r.ContentLength = 1 }, 400},
		{"wrong method", func(r *http.Request, _ url.Values) { r.Method = http.MethodPost }, 405},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, op := auditSearchTransportFixture(t)
			q := auditSearchTransportQuery()
			r := auditSearchTransportRequest(q)
			tc.mutate(r, q)
			r.URL.RawQuery = q.Encode()
			r.RequestURI = r.URL.RequestURI()
			w := serveAuditGet(t, op.Handler, r)
			if w.Code != tc.status || n.calls != 0 || rate.calls != 0 {
				t.Fatalf("rejected request reached native or quota: status=%d", w.Code)
			}
		})
	}
}

func TestAuditSearchHTTPSDoesNotDiscloseUnsafeOrUnadmittedResults(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*auditSearchTransportNative, *auditSearchTransportRate)
		status int
	}{
		{"zero digest", func(n *auditSearchTransportNative, _ *auditSearchTransportRate) {
			n.change = func(out *sessionhttp.AuditSearchResult) { out.QueryDigest = [32]byte{} }
		}, 503},
		{"unrequested field", func(n *auditSearchTransportNative, _ *auditSearchTransportRate) {
			n.change = func(out *sessionhttp.AuditSearchResult) { out.Records[0].Fields[0].Name = "subject.id" }
		}, 503},
		{"native cannot mutate response authority", func(n *auditSearchTransportNative, _ *auditSearchTransportRate) {
			n.mutate = func(input *sessionhttp.AuditSearchInput) { input.Fields[0] = "subject.id" }
			n.change = func(out *sessionhttp.AuditSearchResult) { out.Records[0].Fields[0].Name = "subject.id" }
		}, 503},
		{"hidden value", func(n *auditSearchTransportNative, _ *auditSearchTransportRate) {
			n.change = func(out *sessionhttp.AuditSearchResult) { out.Records[0].Fields[0].Value = "private" }
		}, 503},
		{"no admission", func(n *auditSearchTransportNative, _ *auditSearchTransportRate) { n.admissions = 0 }, 503},
		{"duplicate admission", func(n *auditSearchTransportNative, _ *auditSearchTransportRate) { n.admissions = 2 }, 503},
		{"audited limit", func(_ *auditSearchTransportNative, rate *auditSearchTransportRate) {
			rate.err, rate.retry = identityhttp.ErrRateLimited, time.Second
		}, 429},
		{"backend failure", func(_ *auditSearchTransportNative, rate *auditSearchTransportRate) {
			rate.err = errors.New("private quota error")
		}, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n, rate, op := auditSearchTransportFixture(t)
			tc.change(n, rate)
			w := serveAuditGet(t, op.Handler, auditSearchTransportRequest(auditSearchTransportQuery()))
			var body map[string]any
			if w.Code != tc.status || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body) != 1 || body["error"] == nil {
				t.Fatalf("unsafe, denied or unadmitted result was disclosed: status=%d", w.Code)
			}
			if (tc.status == 429) != (w.Header().Get("Retry-After") == "1") {
				t.Fatal("response retry hint does not match an audited limit")
			}
		})
	}
}

func TestAuditSearchHTTPSPublishesClosedJSONWireContract(t *testing.T) {
	_, _, op := auditSearchTransportFixture(t)
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/reference", Operations: []identityhttp.OperationDescriptor{op}})
	if err != nil {
		t.Fatal(err)
	}
	_, doc, err := identityhttp.NewDocumentedHandler(t.Context(), identityhttp.DocumentConfig{Title: "Identity", Version: "1"}, identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := openapi.ParseJSON(t.Context(), bytes.NewReader(doc.JSON()), parse.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	node := parsed.Raw()
	for _, key := range []string{"paths", "/v1/audit/search", "get", "responses", "200", "content", "application/json", "schema"} {
		var ok bool
		node, ok = node.Lookup(key)
		if !ok {
			t.Fatal("search response schema missing from selected route")
		}
	}
	actual := serveAuditGet(t, op.Handler, auditSearchTransportRequest(auditSearchTransportQuery()))
	for _, tc := range []struct {
		body  []byte
		valid bool
	}{
		{actual.Body.Bytes(), true},
		{[]byte(`{"records":[],"nextCursor":"","queryDigest":"unsigned"}`), false},
		{bytes.Replace(actual.Body.Bytes(), []byte(`"value":"","redacted":true`), []byte(`"value":"private","redacted":true`), 1), false},
	} {
		parsedBody, err := parse.JSON(t.Context(), bytes.NewReader(tc.body), parse.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		report, err := validate.SchemaInstance(t.Context(), parsed, node, parsedBody, validate.InstanceOptions{Direction: validate.DirectionResponse})
		if err != nil || report.Valid() != tc.valid {
			t.Fatalf("search wire validation=%v, expected=%v, err=%v", report.Valid(), tc.valid, err)
		}
	}
}
