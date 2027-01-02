package reference

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const (
	auditListAction          = "identity.audit.list"
	auditListCursorWireLimit = 1024
	// Limit each chronological traversal to one month of the retained stream.
	auditListMaxRange = 31 * 24 * time.Hour
)

// AuditListRequest selects one exact tenant and inclusive UTC recording-time
// range of at most 31 days. Limit is 1..500. Continuations require the same
// query and original session, and expire five minutes after the first page.
type AuditListRequest struct {
	TenantID identity.TenantID
	From, To time.Time
	Cursor   string
	Limit    uint32
}

// AuditListResult contains only permission-filtered projections, in recording
// time and record ID order. A page may be empty yet have a continuation:
// policy filtering never turns one request into an unbounded storage scan.
type AuditListResult struct {
	Records    []AuditProjection
	NextCursor string
	// InvestigationID identifies the retained query, when retention is selected.
	InvestigationID identity.InvestigationID
	// QueryDigest identifies the retained query independently of page position.
	QueryDigest [32]byte
}

// AuditList checks fresh original-cookie authority on every page. It returns
// a page only after its protected access event is acknowledged and the same
// session and permission decisions still hold.
func (f AuditInvestigator) AuditList(ctx context.Context, req AuditListRequest) (AuditListResult, error) {
	return f.auditList(ctx, req, nil)
}

func (f AuditInvestigator) auditList(ctx context.Context, req AuditListRequest, admit func(context.Context, identity.UserID) error) (out AuditListResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = AuditListResult{}, identity.UnavailableError{}
		}
	}()
	query, emptyRange, err := newAuditListQuery(req)
	if err != nil {
		return out, err
	}
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return out, err
	}
	defer done()
	if f.state.tenants[string(req.TenantID)] == nil {
		return out, session.ErrUnauthenticated
	}
	g := f.state.features.auditInvestigation
	if g == nil {
		return out, identity.UnavailableError{}
	}
	work, cancel := context.WithTimeout(work, g.config.MaximumDuration)
	defer cancel()
	source := session.GetRequest{TenantID: req.TenantID, Credential: f.credential}
	observed, err := g.session.Get(work, source)
	if err != nil {
		return out, err
	}
	if !observed.Authenticated {
		return out, session.ErrUnauthenticated
	}
	original, err := observed.Session.Bindings()
	now := g.clock().UTC().Truncate(time.Microsecond)
	if err != nil || original.TenantID != req.TenantID || !freshAuditInvestigator(observed, g.clock()) {
		return out, identity.ForbiddenError{}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		return out, identity.UnavailableError{}
	}
	access := auditReadAccess{owner: g, original: original, id: id, action: auditListAction}
	scope, err := auditListScopeDigest(req, original, g.config.PolicyVersion)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	if allowed, err := access.allow(work, "audit_investigation", string(req.TenantID), ""); err != nil || !allowed {
		return out, access.denyList(work, scope, prohibitedAuditRead(err))
	}
	anchor := now
	var position auditListPosition
	if req.Cursor != "" {
		position, anchor, err = openAuditListCursor(g.config.DigestKey, scope, now, req.Cursor)
		if err != nil || emptyRange || position.after.RecordedAt().Before(query.From()) || position.after.RecordedAt().After(query.Through()) {
			return out, access.denyList(work, scope, identity.InvalidInputError{Field: "audit_list_cursor"})
		}
		if allowed, err := access.allowAt(work, "audit_investigation", string(req.TenantID), "", anchor); err != nil || !allowed {
			return out, access.denyList(work, scope, prohibitedAuditRead(err))
		}
		query, err = audit.NewQuery(audit.QueryInput{Tenant: query.Tenant(), From: query.From(), Through: query.Through(), Limit: req.Limit, After: position.after})
		if err != nil {
			return out, identity.UnavailableError{}
		}
	}
	// Admission knows only the currently authenticated investigator and runs
	// before the adapter opens or advances the committed snapshot. Direct
	// native callers use the same policy and audit path without HTTP quotas.
	if admit != nil {
		if err := admit(work, original.UserID); err != nil {
			return out, err
		}
		if err := work.Err(); err != nil {
			return out, err
		}
		if !freshAuditInvestigator(observed, g.clock()) {
			return out, identity.ForbiddenError{}
		}
	}
	var page audit.Page
	var snapshot auditpg.QuerySnapshotHandle
	if !emptyRange {
		page, snapshot, err = g.reader.QueryCommitted(work, query, auditpg.QuerySnapshotHandle(position.snapshot))
		if errors.Is(err, auditpg.ErrQuerySnapshotInvalid) {
			return out, access.denyList(work, scope, identity.InvalidInputError{Field: "audit_list_cursor"})
		}
		if err != nil {
			return out, identity.UnavailableError{}
		}
	}
	if len(page.Records) > int(req.Limit) {
		return out, identity.UnavailableError{}
	}
	result := AuditListResult{Records: make([]AuditProjection, 0, len(page.Records))}
	granted := make(map[string]auditListGrant)
	for _, record := range page.Records {
		if record.Context().TenantID() != string(req.TenantID) {
			return out, identity.UnavailableError{}
		}
		event := record.Action()
		if !validAuditReadLabel(event) {
			continue
		}
		grant, checked := granted[event]
		if !checked {
			grant, err = access.listGrant(work, event, anchor)
			if err != nil {
				return out, access.denyList(work, scope, err)
			}
			granted[event] = grant
		}
		if grant.allowed {
			if !identity.AuditID(record.ID()).Valid() {
				return out, identity.UnavailableError{}
			}
			result.Records = append(result.Records, projectAuditRecord(record, grant.fields))
		}
	}
	if !page.Next.IsZero() {
		next := auditListPosition{after: page.Next, snapshot: [16]byte(snapshot)}
		result.NextCursor, err = sealAuditListCursor(g.config.DigestKey, scope, g.clock(), anchor, next)
		if err != nil {
			return out, identity.UnavailableError{}
		}
	}
	encoded, err := json.Marshal(result.Records)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	defer clear(encoded)
	evidence := access.listEvidenceDigest(scope, position.after, encoded)
	intentQuery := AuditSearchRequest{TenantID: req.TenantID, From: req.From, To: req.To, Limit: req.Limit,
		Projection: AuditProjectionSpec{Fields: []AuditFieldName{AuditActorID, AuditSubjectID}}}
	investigationID, digest, err := access.appendQueryEvidence(work, intentQuery, anchor, evidence, len(result.Records), len(encoded))
	if err != nil {
		return out, err
	}
	if allowed, err := access.allow(work, "audit_investigation", string(req.TenantID), ""); err != nil || !allowed {
		return out, prohibitedAuditRead(err)
	}
	for event, originalGrant := range granted {
		if !originalGrant.allowed {
			continue
		}
		current, err := access.listGrant(work, event, anchor)
		if err != nil || current != originalGrant {
			return out, prohibitedAuditRead(err)
		}
	}
	if err := access.recheckSession(work, source, observed); err != nil {
		return out, err
	}
	if !validAuditListCursorAnchor(g.clock(), anchor) {
		return out, identity.ForbiddenError{}
	}
	result.InvestigationID, result.QueryDigest = investigationID, digest
	return result, nil
}

func newAuditListQuery(req AuditListRequest) (audit.Query, bool, error) {
	invalid := identity.InvalidInputError{Field: "audit_list_query"}
	if !identity.AuditID(req.TenantID).Valid() || req.Limit == 0 || req.Limit > 500 || len(req.Cursor) > auditListCursorWireLimit {
		return audit.Query{}, false, invalid
	}
	_, fromOffset := req.From.Zone()
	_, toOffset := req.To.Zone()
	if req.From.IsZero() || req.To.IsZero() || fromOffset != 0 || toOffset != 0 || req.From.UTC().Year() < 1 || req.To.UTC().Year() > 9999 ||
		req.To.Before(req.From) || req.To.Sub(req.From) > auditListMaxRange {
		return audit.Query{}, false, invalid
	}
	// Audit storage truncates recording times to microseconds. Round inward so
	// a sub-microsecond caller boundary never includes an out-of-range record.
	from := req.From.UTC().Truncate(time.Microsecond)
	if from.Before(req.From) {
		from = from.Add(time.Microsecond)
	}
	to := req.To.UTC().Truncate(time.Microsecond)
	if from.After(to) {
		return audit.Query{}, true, nil
	}
	tenant, err := audit.Tenant(string(req.TenantID))
	if err != nil {
		return audit.Query{}, false, invalid
	}
	query, err := audit.NewQuery(audit.QueryInput{Tenant: tenant, From: from, Through: to, Limit: req.Limit})
	if err != nil {
		return audit.Query{}, false, invalid
	}
	return query, false, nil
}

func auditListScopeDigest(req AuditListRequest, original session.SessionSpec, revision authorization.Revision) ([32]byte, error) {
	vector, err := original.Authority.Bindings()
	if err != nil {
		return [32]byte{}, err
	}
	encoded, err := json.Marshal(struct {
		Tenant, Investigator, Session, Family, Audience string
		From, To                                        time.Time
		Limit                                           uint32
		Revision                                        authorization.Revision
		Lookup                                          session.TokenDigest
		Authority                                       session.AuthoritySnapshotSpec
	}{string(req.TenantID), string(original.UserID), original.SessionID, original.FamilyID, original.Audience,
		req.From.Round(0).UTC(), req.To.Round(0).UTC(), req.Limit, revision, original.Lookup, vector})
	if err != nil {
		return [32]byte{}, err
	}
	defer clear(encoded)
	digest := sha256.New()
	_, _ = digest.Write([]byte("identity.audit.list/scope/v1\x00"))
	_, _ = digest.Write(encoded)
	return [32]byte(digest.Sum(nil)), nil
}

type auditListGrant struct {
	allowed bool
	fields  [2]bool
}

func (a auditReadAccess) listGrant(ctx context.Context, event string, anchor time.Time) (auditListGrant, error) {
	// Check both clocks at the same policy revision: a later time-based grant
	// cannot widen an old cursor, and the original clock cannot keep a grant
	// that the current policy denies.
	allow := func(kind, id, label string) (bool, error) {
		original, err := a.allowAt(ctx, kind, id, label, anchor)
		if err != nil || !original {
			return false, err
		}
		return a.allow(ctx, kind, id, label)
	}
	allowed, err := allow("audit_event", event, "")
	if err != nil || !allowed {
		return auditListGrant{}, err
	}
	var fields [2]bool
	for i, name := range [...]AuditFieldName{AuditActorID, AuditSubjectID} {
		fields[i], err = allow("audit_field", string(name), event)
		if err != nil {
			return auditListGrant{}, err
		}
	}
	return auditListGrant{allowed: true, fields: fields}, nil
}

func (a auditReadAccess) denyList(ctx context.Context, scope [32]byte, reason error) error {
	_ = a.appendEvidence(ctx, audit.OutcomeDenied, a.listEvidenceDigest(scope, audit.Cursor{}, nil), 0, 0)
	return reason
}

func (a auditReadAccess) listEvidenceDigest(scope [32]byte, after audit.Cursor, projected []byte) string {
	digest := hmac.New(sha256.New, a.owner.config.DigestKey[:])
	_, _ = digest.Write([]byte("identity.audit.list/evidence/v1\x00"))
	_, _ = digest.Write(scope[:])
	_, _ = digest.Write([]byte(after.String()))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write(projected)
	return hex.EncodeToString(digest.Sum(nil))
}
