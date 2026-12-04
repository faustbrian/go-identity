package reference

import (
	"slices"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

const (
	// The identity.audit.search operation caps each indexed predicate family
	// at 64 entries, more narrowly than the shared predicate type's ceiling.
	auditSearchMaxPredicateValues  = 64
	auditSearchMaxProjectionFields = 128
)

// AuditResourceID selects the event's resource identifier independently of
// its actor and subject projection grants.
const AuditResourceID AuditFieldName = "resource.id"

// AuditIndexedPredicates selects exact indexed values, with at least one
// nonempty family and at most 64 distinct values in each family. EventTypes
// use the registered audit label grammar; identifiers are valid UTF-8 of at
// most 512 bytes without control characters. Values are case-sensitive and
// are never trimmed or Unicode-normalized. Search copies and sorts each family.
type AuditIndexedPredicates struct {
	// EventTypes matches registered event classes exactly.
	EventTypes []string
	// ActorIDs matches identifiers of the actors who performed audited actions.
	ActorIDs []identity.ActorID
	// SubjectIDs matches canonical audit subjects of type user.
	SubjectIDs []identity.UserID
	// ResourceIDs matches recorded audited targets without inferring a related user.
	ResourceIDs []string
}

// AuditProjectionSpec requests 1..128 distinct registered fields in the
// supplied order. Search copies Fields; individual grants still control
// disclosure and redaction of each requested field.
type AuditProjectionSpec struct {
	// Fields identifies the requested fields in response order.
	Fields []AuditFieldName
}

// AuditSearchRequest selects one exact tenant and an inclusive UTC recording
// range of at most 31 days, exact predicates, and an ordered projection. Limit
// is 1..500. Cursor is an optional opaque continuation of at most 1024 bytes;
// its authority and binding are checked separately from input normalization.
type AuditSearchRequest struct {
	// TenantID selects the tenant of the original authenticated session.
	TenantID identity.TenantID
	// From is the inclusive UTC lower recording-time boundary.
	From time.Time
	// To is the inclusive UTC upper recording-time boundary.
	To time.Time
	// Predicates selects exact matches and is authorized before storage lookup.
	Predicates AuditIndexedPredicates
	// Projection requests ordered fields, subject to current field grants.
	Projection AuditProjectionSpec
	// Limit bounds each raw page before policy filtering, from 1 to 500.
	Limit uint32
	// Cursor continues the same search and grants no authority.
	Cursor string
}

// AuditSearchResult contains only permission-filtered projections in stable
// recording-time and record-ID order. Records and their fields are caller-owned.
// NextCursor may be present even for an empty page. QueryDigest identifies the
// normalized query, not raw records or unrestricted payloads.
type AuditSearchResult struct {
	// Records contains only authorized projections in stable recording order.
	Records []AuditProjection
	// NextCursor is empty once the snapshot has no further page.
	NextCursor string
	// QueryDigest identifies the normalized query independent of page position.
	QueryDigest [32]byte
	// InvestigationID identifies the retained query, when retention is selected.
	InvestigationID identity.InvestigationID
}

func normalizeAuditSearch(req AuditSearchRequest) (AuditSearchRequest, audit.Query, bool, error) {
	query, emptyRange, err := newAuditListQuery(AuditListRequest{
		TenantID: req.TenantID, From: req.From, To: req.To, Limit: req.Limit, Cursor: req.Cursor,
	})
	if err != nil {
		return AuditSearchRequest{}, audit.Query{}, false, identity.InvalidInputError{Field: "audit_search_query"}
	}
	invalidPredicates := identity.InvalidInputError{Field: "audit_search_predicates"}
	if len(req.Predicates.EventTypes) == 0 && len(req.Predicates.ActorIDs) == 0 && len(req.Predicates.SubjectIDs) == 0 && len(req.Predicates.ResourceIDs) == 0 {
		return AuditSearchRequest{}, audit.Query{}, false, invalidPredicates
	}
	events, valid := normalizedAuditSearchValues(req.Predicates.EventTypes, validAuditReadLabel)
	if !valid {
		return AuditSearchRequest{}, audit.Query{}, false, invalidPredicates
	}
	actors, valid := normalizedAuditSearchValues(req.Predicates.ActorIDs, validAuditSearchIdentifier)
	if !valid {
		return AuditSearchRequest{}, audit.Query{}, false, invalidPredicates
	}
	subjects, valid := normalizedAuditSearchValues(req.Predicates.SubjectIDs, validAuditSearchIdentifier)
	if !valid {
		return AuditSearchRequest{}, audit.Query{}, false, invalidPredicates
	}
	resources, valid := normalizedAuditSearchValues(req.Predicates.ResourceIDs, validAuditSearchIdentifier)
	if !valid {
		return AuditSearchRequest{}, audit.Query{}, false, invalidPredicates
	}

	invalidProjection := identity.InvalidInputError{Field: "audit_search_projection"}
	if len(req.Projection.Fields) == 0 || len(req.Projection.Fields) > auditSearchMaxProjectionFields {
		return AuditSearchRequest{}, audit.Query{}, false, invalidProjection
	}
	seen := make(map[AuditFieldName]bool, len(req.Projection.Fields))
	for _, field := range req.Projection.Fields {
		switch field {
		case AuditActorID, AuditSubjectID, AuditResourceID:
		default:
			return AuditSearchRequest{}, audit.Query{}, false, invalidProjection
		}
		if seen[field] {
			return AuditSearchRequest{}, audit.Query{}, false, invalidProjection
		}
		seen[field] = true
	}

	req.Predicates = AuditIndexedPredicates{EventTypes: events, ActorIDs: actors, SubjectIDs: subjects, ResourceIDs: resources}
	req.Projection.Fields = slices.Clone(req.Projection.Fields)
	if emptyRange {
		// newAuditListQuery has no native query for a range without any
		// representable recording instant. Preserve those same inward bounds.
		from := req.From.UTC().Truncate(time.Microsecond)
		if from.Before(req.From) {
			from = from.Add(time.Microsecond)
		}
		req.From, req.To = from, req.To.UTC().Truncate(time.Microsecond)
	} else {
		req.From, req.To = query.From(), query.Through()
	}
	return req, query, emptyRange, nil
}

func normalizedAuditSearchValues[T ~string](values []T, valid func(string) bool) ([]T, bool) {
	if len(values) == 0 {
		return nil, true
	}
	if len(values) > auditSearchMaxPredicateValues {
		return nil, false
	}
	for _, value := range values {
		if !valid(string(value)) {
			return nil, false
		}
	}
	owned := slices.Clone(values)
	slices.Sort(owned)
	for i := 1; i < len(owned); i++ {
		if owned[i] == owned[i-1] {
			return nil, false
		}
	}
	return owned, true
}

func validAuditSearchIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 512 || !utf8.ValidString(value) {
		return false
	}
	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}
	return true
}
