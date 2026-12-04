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
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

const auditSearchAction = "identity.audit.search"

// AuditSearch returns one authorized, permission-filtered page of exact
// indexed matches. An original ordinary session is required on every call.
// The protected access event must be acknowledged and the original session
// and policy must remain current before the result or query digest is returned.
func (f AuditInvestigator) AuditSearch(ctx context.Context, req AuditSearchRequest) (AuditSearchResult, error) {
	return f.auditSearch(ctx, req, nil)
}

func (f AuditInvestigator) auditSearch(ctx context.Context, req AuditSearchRequest, admit func(context.Context, identity.UserID) error) (out AuditSearchResult, err error) {
	defer func() {
		if recover() != nil {
			out, err = AuditSearchResult{}, identity.UnavailableError{}
		}
	}()
	originalFrom, originalTo := req.From, req.To
	req, query, empty, err := normalizeAuditSearch(req)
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
	access := auditReadAccess{owner: g, original: original, id: id, action: auditSearchAction}
	digest, err := auditSearchQueryDigest(g.config.DigestKey, req)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	caller, err := auditListScopeDigest(AuditListRequest{
		TenantID: req.TenantID, From: req.From, To: req.To, Limit: req.Limit,
	}, original, g.config.PolicyVersion)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	scope := auditSearchCursorScope(digest, caller)
	deny := func(reason error) (AuditSearchResult, error) {
		_ = access.appendEvidence(work, audit.OutcomeDenied, access.searchEvidenceDigest(scope, audit.Cursor{}, nil), 0, 0)
		return AuditSearchResult{}, reason
	}
	if allowed, err := access.allow(work, "audit_investigation", string(req.TenantID), ""); err != nil || !allowed {
		return deny(prohibitedAuditRead(err))
	}
	anchor := now
	var position auditListPosition
	if req.Cursor != "" {
		position, anchor, err = openAuditListCursor(g.config.DigestKey, scope, now, req.Cursor)
		if err != nil || empty || position.after.RecordedAt().Before(query.From()) || position.after.RecordedAt().After(query.Through()) {
			return deny(identity.InvalidInputError{Field: "audit_search_cursor"})
		}
		query, err = audit.NewQuery(audit.QueryInput{Tenant: query.Tenant(), From: query.From(), Through: query.Through(), Limit: req.Limit, After: position.after})
		if err != nil {
			return out, identity.UnavailableError{}
		}
	}
	if err := access.requireSearchSelection(work, req, anchor); err != nil {
		return deny(err)
	}
	// HTTPS admission charges only the already authorized investigator before
	// the adapter opens or advances the snapshot. Direct callers do not have
	// an HTTP quota but follow the identical native policy and audit path.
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
	if !empty {
		page, snapshot, err = g.reader.QueryCommittedIndexed(work, query, searchStoragePredicates(req.Predicates), auditpg.QuerySnapshotHandle(position.snapshot))
		if errors.Is(err, auditpg.ErrQuerySnapshotInvalid) {
			return deny(identity.InvalidInputError{Field: "audit_search_cursor"})
		}
		if err != nil {
			return out, identity.UnavailableError{}
		}
	}
	if len(page.Records) > int(req.Limit) {
		return out, identity.UnavailableError{}
	}
	projected, grants, err := access.projectSearchPage(work, req, page.Records, anchor)
	if err != nil {
		return deny(err)
	}
	result := AuditSearchResult{Records: projected, QueryDigest: digest}
	if !page.Next.IsZero() {
		next := auditListPosition{after: page.Next, snapshot: [16]byte(snapshot)}
		result.NextCursor, err = sealAuditListCursor(g.config.DigestKey, scope, g.clock(), anchor, next)
		if err != nil {
			return out, identity.UnavailableError{}
		}
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		return out, identity.UnavailableError{}
	}
	defer clear(encoded)
	evidence := access.searchEvidenceDigest(scope, position.after, encoded)
	intentQuery := req
	if empty {
		intentQuery.From, intentQuery.To = originalFrom, originalTo
	}
	investigationID, retainedDigest, err := access.appendQueryEvidence(work, intentQuery, anchor, evidence, len(projected), len(encoded))
	if err != nil {
		return out, err
	}
	if investigationID != "" && retainedDigest != result.QueryDigest {
		return out, identity.UnavailableError{}
	}
	if err := access.requireSearchSelection(work, req, anchor); err != nil {
		return out, err
	}
	for event, previous := range grants {
		if !previous.event {
			continue
		}
		current, err := access.searchGrant(work, event, req.Projection.Fields, anchor)
		if err != nil || current != previous {
			return out, prohibitedAuditRead(err)
		}
	}
	if err := access.recheckSession(work, source, observed); err != nil {
		return out, err
	}
	if !validAuditListCursorAnchor(g.clock(), anchor) {
		return out, identity.ForbiddenError{}
	}
	result.InvestigationID = investigationID
	return result, nil
}

func searchStoragePredicates(input AuditIndexedPredicates) auditpg.IndexedQueryPredicates {
	actors := make([]string, len(input.ActorIDs))
	for i, value := range input.ActorIDs {
		actors[i] = string(value)
	}
	subjects := make([]string, len(input.SubjectIDs))
	for i, value := range input.SubjectIDs {
		subjects[i] = string(value)
	}
	return auditpg.IndexedQueryPredicates{
		Actions: input.EventTypes, ActorIDs: actors, SubjectIDs: subjects, ResourceIDs: input.ResourceIDs,
	}
}

func (a auditReadAccess) requireSearchSelection(ctx context.Context, req AuditSearchRequest, anchor time.Time) error {
	require := func(kind, value string) error {
		allowed, err := a.searchAllowed(ctx, kind, value, "", anchor)
		if err != nil || !allowed {
			return prohibitedAuditRead(err)
		}
		return nil
	}
	if err := require("audit_investigation", string(req.TenantID)); err != nil {
		return err
	}
	for _, value := range req.Predicates.EventTypes {
		if err := require("audit_event", value); err != nil {
			return err
		}
	}
	for _, value := range req.Predicates.ActorIDs {
		if err := require("audit_search_actor", string(value)); err != nil {
			return err
		}
	}
	for _, value := range req.Predicates.SubjectIDs {
		if err := require("audit_search_subject", string(value)); err != nil {
			return err
		}
	}
	for _, value := range req.Predicates.ResourceIDs {
		if err := require("audit_search_resource", value); err != nil {
			return err
		}
	}
	return nil
}

func (a auditReadAccess) searchAllowed(ctx context.Context, kind, id, event string, anchor time.Time) (bool, error) {
	allowed, err := a.allowAt(ctx, kind, id, event, anchor)
	if err != nil || !allowed {
		return false, err
	}
	return a.allow(ctx, kind, id, event)
}

type auditSearchGrant struct {
	event, actor, subject, resource bool
}

func (a auditReadAccess) searchGrant(ctx context.Context, event string, fields []AuditFieldName, anchor time.Time) (auditSearchGrant, error) {
	allowed, err := a.searchAllowed(ctx, "audit_event", event, "", anchor)
	if err != nil || !allowed {
		return auditSearchGrant{}, err
	}
	grants := auditSearchGrant{event: true}
	var subjectNeeded bool
	for _, field := range fields {
		switch field {
		case AuditActorID:
			grants.actor, err = a.searchAllowed(ctx, "audit_field", string(field), event, anchor)
		case AuditSubjectID:
			subjectNeeded = true
		case AuditResourceID:
			subjectNeeded = true
			grants.resource, err = a.searchAllowed(ctx, "audit_field", string(field), event, anchor)
		}
		if err != nil {
			return auditSearchGrant{}, err
		}
	}
	if subjectNeeded {
		grants.subject, err = a.searchAllowed(ctx, "audit_field", string(AuditSubjectID), event, anchor)
	}
	return grants, err
}

func (a auditReadAccess) projectSearchPage(ctx context.Context, req AuditSearchRequest, records []audit.Record, anchor time.Time) ([]AuditProjection, map[string]auditSearchGrant, error) {
	projected := make([]AuditProjection, 0, len(records))
	grants := make(map[string]auditSearchGrant)
	for _, record := range records {
		if record.Context().TenantID() != string(req.TenantID) {
			return nil, nil, identity.UnavailableError{}
		}
		event := record.Action()
		if !validAuditReadLabel(event) {
			continue
		}
		grant, known := grants[event]
		if !known {
			var err error
			grant, err = a.searchGrant(ctx, event, req.Projection.Fields, anchor)
			if err != nil {
				return nil, nil, err
			}
			grants[event] = grant
		}
		if !grant.event {
			continue
		}
		if !identity.AuditID(record.ID()).Valid() {
			return nil, nil, identity.UnavailableError{}
		}
		projected = append(projected, projectAuditSearchRecord(record, req.Projection.Fields, grant))
	}
	return projected, grants, nil
}

func projectAuditSearchRecord(record audit.Record, fields []AuditFieldName, grant auditSearchGrant) AuditProjection {
	result := AuditProjection{
		RecordID: identity.AuditID(record.ID()), TenantID: identity.TenantID(record.Context().TenantID()),
		EventType: record.Action(), OccurredAt: record.OccurredAt(),
		Fields: make([]AuditProjectedField, 0, len(fields)),
	}
	subject := record.Subject()
	for _, name := range fields {
		field := AuditProjectedField{Name: name, Redacted: true}
		var value string
		switch name {
		case AuditActorID:
			if grant.actor {
				value = record.Actor().ID()
			}
		case AuditSubjectID:
			if grant.subject && subject.Type() == "user" {
				value = subject.ID()
			}
		case AuditResourceID:
			// A user-targeted event stores the user in both logical views.
			// A resource grant alone must not bypass user-field redaction.
			if grant.resource && (subject.Type() != "user" || grant.subject) {
				value = subject.ID()
			}
		}
		if value != "" {
			field.Value = identity.AttributeScalar{Kind: identity.AttributeString, String: value}
			field.Redacted = false
		}
		result.Fields = append(result.Fields, field)
	}
	return result
}

func auditSearchCursorScope(query, caller [32]byte) [32]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("identity.audit.search/cursor-scope/v1\x00"))
	_, _ = hash.Write(query[:])
	_, _ = hash.Write(caller[:])
	return [32]byte(hash.Sum(nil))
}

func (a auditReadAccess) searchEvidenceDigest(scope [32]byte, after audit.Cursor, projected []byte) string {
	digest := hmac.New(sha256.New, a.owner.config.DigestKey[:])
	_, _ = digest.Write([]byte("identity.audit.search/evidence/v1\x00"))
	_, _ = digest.Write(scope[:])
	_, _ = digest.Write([]byte(after.String()))
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write(projected)
	return hex.EncodeToString(digest.Sum(nil))
}
