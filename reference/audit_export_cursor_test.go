package reference

import (
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

func FuzzAuditExportCursor(f *testing.F) {
	key, scope := auditListCursorTestKeys()
	anchor := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	position := auditListCursorTestPosition(f, anchor.Add(-time.Hour), "row", 42)
	valid, err := sealAuditExportCursor(key, scope, anchor, anchor, position)
	if err != nil {
		f.Fatal(err)
	}
	for _, value := range []string{valid, "", "aec1.", "alc2." + strings.TrimPrefix(valid, "aec1."), position.after.String(), strings.Repeat("a", 1025)} {
		f.Add(value)
	}
	f.Fuzz(func(t *testing.T, value string) {
		opened, carried, err := openAuditExportCursor(key, scope, anchor, value)
		if err == nil {
			if opened != position || carried != anchor {
				t.Fatal("original opaque continuation lost its authenticated position or anchor")
			}
			return
		}
		if value == valid || err != errInvalidAuditExportCursor || opened != (auditListPosition{}) || !carried.IsZero() {
			t.Fatal("malformed export continuation returned private state or an unsanitized error")
		}
	})
}

func TestAuditExportCursorRoundTripOpaqueAndBounded(t *testing.T) {
	key, scope := auditListCursorTestKeys()
	anchor := time.Date(2026, 12, 4, 10, 11, 12, 123456789, time.FixedZone("local", 7200))
	var tokenLength int
	for _, id := range []string{"row", strings.Repeat("q", 128), "row/" + strings.Repeat("z", 296)} {
		position := auditListCursorTestPosition(t, anchor.Add(-time.Hour), id, 42)
		token, err := sealAuditExportCursor(key, scope, anchor, anchor, position)
		if err != nil {
			t.Fatal("valid snapshot export continuation rejected", err)
		}
		if !strings.HasPrefix(token, "aec1.") || len(token) > 1024 || len(token) == 0 {
			t.Fatal("export continuation violates the operation prefix or public size ceiling")
		}
		if tokenLength != 0 && len(token) != tokenLength {
			t.Fatal("continuation length discloses the native locator length")
		}
		tokenLength = len(token)
		if strings.Contains(token, position.after.String()) {
			t.Fatal("export continuation exposes a native locator")
		}
		opened, carried, err := openAuditExportCursor(key, scope, anchor.Add(time.Minute), token)
		if err != nil || opened != position || carried != anchor.UTC().Truncate(time.Microsecond) || carried.Location() != time.UTC {
			t.Fatal("export continuation lost its authenticated position or original anchor", err)
		}
		again, err := sealAuditExportCursor(key, scope, anchor, anchor, position)
		if err != nil || again == token {
			t.Fatal("export sealing must use a fresh nonce", err)
		}
	}
}

func TestAuditExportCursorRejectsTamperWrongScopeAndCrossOperation(t *testing.T) {
	key, scope := auditListCursorTestKeys()
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	position := auditListCursorTestPosition(t, now.Add(-time.Hour), "row", 42)
	token, err := sealAuditExportCursor(key, scope, now, now, position)
	if err != nil {
		t.Fatal(err)
	}
	listToken, err := sealAuditListCursor(key, scope, now, now, position)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, wrongScope := key, scope
	wrongKey[0] ^= 1
	wrongScope[0] ^= 1
	for _, tc := range []struct {
		name  string
		key   [32]byte
		scope [32]byte
		token string
	}{
		{"wrong key", wrongKey, scope, token},
		{"wrong scope", key, wrongScope, token},
		{"zero key", [32]byte{}, scope, token},
		{"zero scope", key, [32]byte{}, token},
		{"empty", key, scope, ""},
		{"prefix alone", key, scope, "aec1."},
		{"oversized", key, scope, strings.Repeat("a", 1025)},
		{"tampered", key, scope, auditListCursorTestTamper(token)},
		{"truncated", key, scope, token[:len(token)-1]},
		{"padding", key, scope, token + "="},
		{"leading space", key, scope, " " + token},
		{"trailing space", key, scope, token + " "},
		{"newline", key, scope, token[:20] + "\n" + token[20:]},
		{"native position", key, scope, position.after.String()},
		{"list cursor", key, scope, listToken},
		{"list prefix substitution", key, scope, "aec1." + strings.TrimPrefix(listToken, "alc2.")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opened, anchor, err := openAuditExportCursor(tc.key, tc.scope, now, tc.token)
			if err != errInvalidAuditExportCursor || opened != (auditListPosition{}) || !anchor.IsZero() {
				t.Fatal("invalid export continuation must return only the sanitized sentinel and zero values")
			}
		})
	}
	for _, substituted := range []string{token, "alc2." + strings.TrimPrefix(token, "aec1.")} {
		opened, anchor, err := openAuditListCursor(key, scope, now, substituted)
		if err != errInvalidAuditListCursor || opened != (auditListPosition{}) || !anchor.IsZero() {
			t.Fatal("export cursor became a list cursor through prefix substitution")
		}
	}
}

func TestAuditExportCursorAbsoluteSnapshotCutoffDoesNotRenew(t *testing.T) {
	key, scope := auditListCursorTestKeys()
	anchor := time.Date(2026, 12, 4, 10, 0, 0, 123456000, time.UTC)
	position := auditListCursorTestPosition(t, anchor.Add(-time.Hour), "row", 42)
	token, err := sealAuditExportCursor(key, scope, anchor, anchor, position)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		ok   bool
	}{
		{"at anchor", anchor, true},
		{"before cutoff", anchor.Add(5*time.Minute - time.Microsecond), true},
		{"at cutoff", anchor.Add(5 * time.Minute), false},
		{"after cutoff", anchor.Add(5*time.Minute + time.Microsecond), false},
		{"before anchor", anchor.Add(-time.Microsecond), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opened, carried, err := openAuditExportCursor(key, scope, tc.now, token)
			if tc.ok {
				if err != nil || opened != position || carried != anchor {
					t.Fatal("valid original snapshot anchor rejected or changed", err)
				}
				return
			}
			if err != errInvalidAuditExportCursor || opened != (auditListPosition{}) || !carried.IsZero() {
				t.Fatal("expired or future snapshot anchor accepted")
			}
		})
	}
	_, carried, err := openAuditExportCursor(key, scope, anchor.Add(4*time.Minute), token)
	if err != nil {
		t.Fatal(err)
	}
	next := auditListCursorTestPosition(t, anchor.Add(-time.Hour), "next", 42)
	next.snapshot = position.snapshot
	continued, err := sealAuditExportCursor(key, scope, anchor.Add(4*time.Minute), carried, next)
	if err != nil {
		t.Fatal(err)
	}
	if _, carried, err := openAuditExportCursor(key, scope, anchor.Add(5*time.Minute-time.Microsecond), continued); err != nil || carried != anchor {
		t.Fatal("continuation changed the original snapshot anchor", err)
	}
	if _, _, err := openAuditExportCursor(key, scope, anchor.Add(5*time.Minute), continued); err != errInvalidAuditExportCursor {
		t.Fatal("next segment renewed the original five-minute snapshot cutoff")
	}
}

func TestAuditExportCursorSealFailsClosed(t *testing.T) {
	key, scope := auditListCursorTestKeys()
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	position := auditListCursorTestPosition(t, now.Add(-time.Hour), "row", 42)
	for _, tc := range []struct {
		name     string
		key      [32]byte
		scope    [32]byte
		anchor   time.Time
		position auditListPosition
	}{
		{"zero key", [32]byte{}, scope, now, position},
		{"zero scope", key, [32]byte{}, now, position},
		{"zero position", key, scope, now, auditListPosition{}},
		{"missing persisted snapshot", key, scope, now, auditListPosition{after: position.after}},
		{"live position", key, scope, now, auditListPosition{after: auditListCursorTestLivePosition(t, now), snapshot: position.snapshot}},
		{"oversized position", key, scope, now, auditListCursorTestPosition(t, now, strings.Repeat("x", 1024), 42)},
		{"zero anchor", key, scope, time.Time{}, position},
		{"future anchor", key, scope, now.Add(time.Microsecond), position},
		{"expired anchor", key, scope, now.Add(-5 * time.Minute), position},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, err := sealAuditExportCursor(tc.key, tc.scope, now, tc.anchor, tc.position)
			if token != "" || err != errInvalidAuditExportCursor {
				t.Fatal("unrepresentable export continuation must fail closed")
			}
		})
	}
}

func TestAuditExportCursorScopeBindsPrincipalAndExactExportFacts(t *testing.T) {
	req, original := auditExportCursorScopeFixture(t)
	const revision authorization.Revision = 9
	scope, err := auditExportCursorScope(req, original, revision)
	if err != nil || scope == ([32]byte{}) {
		t.Fatal("valid export facts did not produce scope", err)
	}
	for name, edit := range map[string]func(*AuditExportRequest, *session.SessionSpec, *authorization.Revision){
		"tenant":             func(r *AuditExportRequest, _ *session.SessionSpec, _ *authorization.Revision) { r.TenantID = "other" },
		"session tenant":     func(_ *AuditExportRequest, s *session.SessionSpec, _ *authorization.Revision) { s.TenantID = "other" },
		"investigator":       func(_ *AuditExportRequest, s *session.SessionSpec, _ *authorization.Revision) { s.UserID = "other" },
		"session":            func(_ *AuditExportRequest, s *session.SessionSpec, _ *authorization.Revision) { s.SessionID = "other" },
		"family":             func(_ *AuditExportRequest, s *session.SessionSpec, _ *authorization.Revision) { s.FamilyID = "other" },
		"audience":           func(_ *AuditExportRequest, s *session.SessionSpec, _ *authorization.Revision) { s.Audience = "other" },
		"session version":    func(_ *AuditExportRequest, s *session.SessionSpec, _ *authorization.Revision) { s.Version++ },
		"family version":     func(_ *AuditExportRequest, s *session.SessionSpec, _ *authorization.Revision) { s.FamilyVersion++ },
		"lookup key version": func(_ *AuditExportRequest, s *session.SessionSpec, _ *authorization.Revision) { s.Lookup.KeyVersion++ },
		"lookup digest":      func(_ *AuditExportRequest, s *session.SessionSpec, _ *authorization.Revision) { s.Lookup.Sum[31] ^= 1 },
		"investigation": func(r *AuditExportRequest, _ *session.SessionSpec, _ *authorization.Revision) {
			r.InvestigationID = "case-a"
		},
		"query digest": func(r *AuditExportRequest, _ *session.SessionSpec, _ *authorization.Revision) { r.QueryDigest[31] ^= 1 },
		"format": func(r *AuditExportRequest, _ *session.SessionSpec, _ *authorization.Revision) {
			r.Format = AuditExportCSV
		},
		"reason": func(r *AuditExportRequest, _ *session.SessionSpec, _ *authorization.Revision) { r.Reason = "fraud" },
		"policy": func(_ *AuditExportRequest, _ *session.SessionSpec, rev *authorization.Revision) { *rev++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed, actor, policy := req, original, revision
			edit(&changed, &actor, &policy)
			got, err := auditExportCursorScope(changed, actor, policy)
			if err != nil || got == scope || got == ([32]byte{}) {
				t.Fatal("changed principal or exact export fact reused original scope", err)
			}
		})
	}
	vector, err := original.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*session.AuthoritySnapshotSpec){
		"global":                func(v *session.AuthoritySnapshotSpec) { v.Global.Version++ },
		"tenant":                func(v *session.AuthoritySnapshotSpec) { v.Tenant.Version++ },
		"user":                  func(v *session.AuthoritySnapshotSpec) { v.User.Version++ },
		"identifier":            func(v *session.AuthoritySnapshotSpec) { v.Identifier.Version++ },
		"credential":            func(v *session.AuthoritySnapshotSpec) { v.Credential.Version++ },
		"family":                func(v *session.AuthoritySnapshotSpec) { v.SessionFamily.Version++ },
		"session":               func(v *session.AuthoritySnapshotSpec) { v.Session.Version++ },
		"authorization key":     func(v *session.AuthoritySnapshotSpec) { v.Authorization.ScopeKey = "other-authorization" },
		"authorization version": func(v *session.AuthoritySnapshotSpec) { v.Authorization.Version++ },
		"organization": func(v *session.AuthoritySnapshotSpec) {
			v.ActiveOrganizationID = "org-a"
			v.Organization = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "organization", Version: 1}}
		},
		"factor": func(v *session.AuthoritySnapshotSpec) {
			v.Factor = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "factor", Version: 1}}
		},
		"passkey": func(v *session.AuthoritySnapshotSpec) {
			v.Passkey = session.OptionalAuthorityBinding{Present: true, Binding: session.AuthorityBinding{ScopeKey: "passkey", Version: 1}}
		},
	} {
		t.Run("authority/"+name, func(t *testing.T) {
			changed, actor := vector, original
			edit(&changed)
			actor.Authority, err = session.NewAuthoritySnapshot(changed)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := auditExportCursorScope(req, actor, revision); err != nil || got == scope {
				t.Fatal("changed current authority vector reused original scope", err)
			}
		})
	}
	original.Authority = session.AuthoritySnapshot{}
	if got, err := auditExportCursorScope(req, original, revision); err == nil || got != ([32]byte{}) {
		t.Fatal("missing current authority vector produced usable scope")
	}
}

func TestAuditExportCursorScopeIgnoresSegmentBudgetsAndTransportCustody(t *testing.T) {
	req, original := auditExportCursorScopeFixture(t)
	scope, err := auditExportCursorScope(req, original, 9)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*AuditExportRequest){
		"record budget":        func(r *AuditExportRequest) { r.MaximumRecords-- },
		"byte budget":          func(r *AuditExportRequest) { r.MaximumBytes-- },
		"inbound continuation": func(r *AuditExportRequest) { r.Cursor = "aec1.original" },
		"idempotency key": func(r *AuditExportRequest) {
			var err error
			r.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("new-export-segment-key"))
			if err != nil {
				t.Fatal(err)
			}
		},
		"csrf": func(r *AuditExportRequest) {
			var err error
			r.CSRF, err = session.NewCSRFToken()
			if err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := req
			edit(&changed)
			if got, err := auditExportCursorScope(changed, original, 9); err != nil || got != scope {
				t.Fatal("segment budget or transport proof changed traversal scope", err)
			}
		})
	}
}

func auditExportCursorScopeFixture(t *testing.T) (AuditExportRequest, session.SessionSpec) {
	t.Helper()
	req := auditExportContractFixture(t)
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
	return req, session.SessionSpec{TenantID: req.TenantID, UserID: "investigator-a", SessionID: "session-a", FamilyID: "family-a", Audience: "identity", Version: 1, FamilyVersion: 1,
		Lookup: session.TokenDigest{KeyVersion: 1, Sum: [32]byte{0x42}}, Authority: authority}
}
