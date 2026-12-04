package reference

import (
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func TestAuditListQueryUsesInclusiveNativeRecordingBounds(t *testing.T) {
	start := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	req := AuditListRequest{TenantID: "tenant-a", From: start.Add(1), To: start.Add(2*time.Microsecond + 1), Limit: 500}
	query, empty, err := newAuditListQuery(req)
	if err != nil || empty || query.Limit() != 500 || !query.From().Equal(start.Add(time.Microsecond)) || !query.Through().Equal(start.Add(2*time.Microsecond)) {
		t.Fatal("precise range did not select only inclusive representable PostgreSQL instants")
	}
	req.To = req.From.Add(5)
	if _, empty, err := newAuditListQuery(req); err != nil || !empty {
		t.Fatal("valid sub-microsecond range should succeed without selecting an outside record")
	}
	req.From, req.To = start, start
	if query, empty, err := newAuditListQuery(req); err != nil || empty || !query.From().Equal(query.Through()) {
		t.Fatal("exact representable instant should include its records")
	}
}

func TestAuditListQueryRejectsUnboundedOrMalformedInputs(t *testing.T) {
	start := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	valid := AuditListRequest{TenantID: "tenant-a", From: start, To: start.Add(time.Hour), Limit: 1}
	for name, change := range map[string]func(*AuditListRequest){
		"tenant":     func(r *AuditListRequest) { r.TenantID = "" },
		"from":       func(r *AuditListRequest) { r.From = time.Time{} },
		"to":         func(r *AuditListRequest) { r.To = time.Time{} },
		"non-UTC":    func(r *AuditListRequest) { r.From = start.In(time.FixedZone("other", 60)) },
		"reversed":   func(r *AuditListRequest) { r.To = start.Add(-1) },
		"wide":       func(r *AuditListRequest) { r.To = start.Add(31*24*time.Hour + 1) },
		"limit-zero": func(r *AuditListRequest) { r.Limit = 0 },
		"limit-high": func(r *AuditListRequest) { r.Limit = 501 },
		"cursor":     func(r *AuditListRequest) { r.Cursor = strings.Repeat("a", 1025) },
	} {
		t.Run(name, func(t *testing.T) {
			req := valid
			change(&req)
			if _, _, err := newAuditListQuery(req); err == nil {
				t.Fatal("invalid audit list request reached the native query")
			}
		})
	}
}

func TestAuditListCursorScopeBindsQuerySessionAndPolicy(t *testing.T) {
	now := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	req := AuditListRequest{TenantID: "tenant-a", From: now.Add(-time.Hour), To: now, Limit: 2}
	vector := session.AuthoritySnapshotSpec{
		Global: session.AuthorityBinding{ScopeKey: "global", Version: 1}, Tenant: session.AuthorityBinding{ScopeKey: "tenant", Version: 1},
		User: session.AuthorityBinding{ScopeKey: "user", Version: 1}, Identifier: session.AuthorityBinding{ScopeKey: "identifier", Version: 1},
		Credential: session.AuthorityBinding{ScopeKey: "credential", Version: 1}, SessionFamily: session.AuthorityBinding{ScopeKey: "family", Version: 1},
		Session: session.AuthorityBinding{ScopeKey: "session", Version: 1}, Authorization: session.AuthorityBinding{ScopeKey: "authorization", Version: 1},
	}
	authority, err := session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	actor := session.SessionSpec{TenantID: req.TenantID, UserID: "investigator-a", SessionID: "session-a", FamilyID: "family-a", Audience: "identity", Authority: authority}
	bound, err := auditListScopeDigest(req, actor, 9)
	if err != nil || bound == ([32]byte{}) {
		t.Fatal("valid scope did not produce cursor binding", err)
	}
	continued := req
	continued.Cursor = "returned-cursor"
	if digest, err := auditListScopeDigest(continued, actor, 9); err != nil || digest != bound {
		t.Fatal("continuation rebound to the randomized cursor instead of the original query")
	}
	for name, change := range map[string]func(*AuditListRequest, *session.SessionSpec){
		"tenant":     func(r *AuditListRequest, _ *session.SessionSpec) { r.TenantID = "other" },
		"from":       func(r *AuditListRequest, _ *session.SessionSpec) { r.From = r.From.Add(1) },
		"to":         func(r *AuditListRequest, _ *session.SessionSpec) { r.To = r.To.Add(1) },
		"limit":      func(r *AuditListRequest, _ *session.SessionSpec) { r.Limit++ },
		"actor":      func(_ *AuditListRequest, s *session.SessionSpec) { s.UserID = identity.UserID("investigator-b") },
		"session-id": func(_ *AuditListRequest, s *session.SessionSpec) { s.SessionID = "session-b" },
		"lookup":     func(_ *AuditListRequest, s *session.SessionSpec) { s.Lookup.Sum[0] = 1 },
		"authority": func(_ *AuditListRequest, s *session.SessionSpec) {
			changed := vector
			changed.Authorization.Version++
			s.Authority, _ = session.NewAuthoritySnapshot(changed)
		},
	} {
		t.Run(name, func(t *testing.T) {
			request, investigator := req, actor
			change(&request, &investigator)
			if digest, err := auditListScopeDigest(request, investigator, 9); err != nil || digest == bound {
				t.Fatal("changed scope reused the original binding", err)
			}
		})
	}
	if digest, err := auditListScopeDigest(req, actor, 10); err != nil || digest == bound {
		t.Fatal("updated policy revision reused the original binding", err)
	}
}
