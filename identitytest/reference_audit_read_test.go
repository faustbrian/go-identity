package identitytest_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/identitytest"
)

func TestReferenceAuditReadLoopback(t *testing.T) {
	if os.Getenv("IDENTITYTEST_REFERENCE_AUDIT_READ_STDIN") != "1" {
		t.Skip("no isolated Reference audit read fixture supplied")
	}
	var fixture struct {
		referenceAdminMFAContinuation
		From, To  time.Time
		RecordIDs []identity.AuditID
	}
	readReferenceAdminConsumerFixture(t, &fixture)
	if !validReferenceAdminMFAContinuation(fixture.referenceAdminMFAContinuation) || len(fixture.RecordIDs) < 1 || len(fixture.RecordIDs) > 2 || !fixture.RecordIDs[0].Valid() {
		t.Fatal("invalid isolated Reference audit read fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	auth := completeReferenceAdminMFA(t, ctx, fixture.referenceAdminMFAContinuation)
	origin := auth.origin.String()
	read := func(res *http.Response, err error, path string, status int, anonymous bool) map[string]json.RawMessage {
		t.Helper()
		if err != nil || res == nil {
			t.Fatal("audit read did not complete over verified HTTPS")
		}
		defer res.Body.Close()
		if res.StatusCode != status || !referenceAdminInventoryHTTPS(res, origin+path, http.MethodGet) ||
			res.Request.ContentLength != 0 || res.Header.Get("Cache-Control") != "no-store" || len(res.Header.Values("Set-Cookie")) != 0 {
			t.Fatalf("audit read did not preserve its native verified response (HTTP %d)", res.StatusCode)
		}
		cookies := res.Request.Cookies()
		if anonymous && len(cookies) != 0 || !anonymous && (len(cookies) != 1 || len(auth.original) != 1 || cookies[0].Name != auth.original[0].Name || cookies[0].Value != auth.original[0].Value) {
			t.Fatal("audit read selected different session custody")
		}
		var body map[string]json.RawMessage
		if readReferenceConsumerJSON(res, &body) != nil || body == nil {
			t.Fatal("audit read did not return its native JSON response")
		}
		return body
	}
	if len(fixture.RecordIDs) == 1 {
		id := fixture.RecordIDs[0]
		res, err := identitytest.IdentitytestAuditGet(t, ctx, identitytest.AuditGetRequest{Client: auth.client, Origin: origin, Session: &auth.adopted, RecordID: id})
		path := "/v1/audit/get?" + (url.Values{"recordID": {string(id)}}).Encode()
		body := read(res, err, path, http.StatusOK, false)
		if len(body) != 1 || body["record"] == nil {
			t.Fatal("audit get changed the native response envelope")
		}
		checkReferenceAuditProjection(t, body["record"], id)
	} else {
		proveReferenceAuditListConsumer(t, ctx, auth, fixture.From, fixture.To, fixture.RecordIDs, read)
	}
	t.Log("identitytest native audit read verified")
}

func proveReferenceAuditListConsumer(t *testing.T, ctx context.Context, auth referenceAdminMFASession, from, to time.Time, ids []identity.AuditID, read func(*http.Response, error, string, int, bool) map[string]json.RawMessage) {
	t.Helper()
	if !ids[1].Valid() || ids[0] == ids[1] || !from.Before(to) {
		t.Fatal("invalid exact native recorded-time order in audit list fixture")
	}
	req := identitytest.AuditListRequest{Client: auth.client, Origin: auth.origin.String(), Session: &auth.adopted, From: from, To: to, Limit: 1}
	pagePath := func(cursor string) string {
		query := url.Values{"from": {from.Format(time.RFC3339Nano)}, "to": {to.Format(time.RFC3339Nano)}, "limit": {"1"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		return "/v1/audit/list?" + query.Encode()
	}
	for i, id := range ids {
		res, err := identitytest.IdentitytestAuditList(t, ctx, req)
		body := read(res, err, pagePath(req.Cursor), http.StatusOK, false)
		var rows []json.RawMessage
		var next string
		if len(body) != 2 || json.Unmarshal(body["records"], &rows) != nil || len(rows) != 1 || json.Unmarshal(body["nextCursor"], &next) != nil ||
			i == 0 && next == "" || i == 1 && next != "" {
			t.Fatal("audit list did not retain an exact two-page native traversal")
		}
		checkReferenceAuditProjection(t, rows[0], id)
		req.Cursor = next
	}
	req.Session = nil
	res, err := identitytest.IdentitytestAuditList(t, ctx, req)
	body := read(res, err, pagePath(""), http.StatusForbidden, true)
	var code string
	if len(body) != 1 || json.Unmarshal(body["error"], &code) != nil || code != "denied" {
		t.Fatal("anonymous audit request did not retain the native safe denial")
	}
}

func checkReferenceAuditProjection(t *testing.T, data json.RawMessage, id identity.AuditID) {
	t.Helper()
	var keys map[string]json.RawMessage
	var projection struct {
		RecordID   identity.AuditID `json:"recordID"`
		TenantID   string           `json:"tenantID"`
		EventType  string           `json:"eventType"`
		OccurredAt time.Time        `json:"occurredAt"`
		Fields     []struct {
			Name, Value string
			Redacted    bool
		} `json:"fields"`
	}
	if json.Unmarshal(data, &keys) != nil || len(keys) != 5 || json.Unmarshal(data, &projection) != nil ||
		projection.RecordID != id || projection.TenantID == "" || projection.EventType != "identity.session.create" || projection.OccurredAt.IsZero() {
		t.Fatal("audit read did not return the exact bounded native projection")
	}
	for _, field := range projection.Fields {
		if field.Name != "actor.id" && field.Name != "subject.id" || field.Redacted && field.Value != "" {
			t.Fatal("audit read exposed data outside its native field grant")
		}
	}
}
