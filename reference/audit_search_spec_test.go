package reference

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestNormalizeAuditSearchOwnsExactSortedPredicatesAndOrderedProjection(t *testing.T) {
	req := auditSearchSpecRequest()
	req.Predicates = AuditIndexedPredicates{
		EventTypes:  []string{"user.updated", "user.created"},
		ActorIDs:    []identity.ActorID{"é", "e\u0301", "Actor", "actor"},
		SubjectIDs:  []identity.UserID{"Subject", " subject "},
		ResourceIDs: []string{"Resource", " resource "},
	}
	req.Projection.Fields = []AuditFieldName{AuditResourceID, AuditSubjectID, AuditActorID}
	original := req
	original.Predicates.EventTypes = slices.Clone(req.Predicates.EventTypes)
	original.Predicates.ActorIDs = slices.Clone(req.Predicates.ActorIDs)
	original.Predicates.SubjectIDs = slices.Clone(req.Predicates.SubjectIDs)
	original.Predicates.ResourceIDs = slices.Clone(req.Predicates.ResourceIDs)
	original.Projection.Fields = slices.Clone(req.Projection.Fields)

	got, query, empty, err := normalizeAuditSearch(req)
	tenant, exact := query.Tenant().TenantID()
	if err != nil || empty || !query.Valid() || !exact || tenant != string(req.TenantID) || query.Limit() != req.Limit {
		t.Fatal("valid search did not produce its bounded tenant query", err)
	}
	if !reflect.DeepEqual(req, original) {
		t.Fatal("normalization mutated caller-owned input")
	}
	want := AuditIndexedPredicates{
		EventTypes:  []string{"user.created", "user.updated"},
		ActorIDs:    []identity.ActorID{"Actor", "actor", "e\u0301", "é"},
		SubjectIDs:  []identity.UserID{" subject ", "Subject"},
		ResourceIDs: []string{" resource ", "Resource"},
	}
	if !reflect.DeepEqual(got.Predicates, want) || !slices.Equal(got.Projection.Fields, original.Projection.Fields) {
		t.Fatal("normalization changed exact identifiers, set ordering, or projection order")
	}
	got.Predicates.EventTypes[0] = "changed"
	got.Predicates.ActorIDs[0] = "changed"
	got.Predicates.SubjectIDs[0] = "changed"
	got.Predicates.ResourceIDs[0] = "changed"
	got.Projection.Fields[0] = AuditActorID
	if !reflect.DeepEqual(req, original) {
		t.Fatal("normalized collections alias the caller's collections")
	}

	got, _, _, err = normalizeAuditSearch(req)
	if err != nil {
		t.Fatal(err)
	}
	req.Predicates.EventTypes[0] = "caller.changed"
	req.Predicates.ActorIDs[0] = "caller-changed"
	req.Predicates.SubjectIDs[0] = "caller-changed"
	req.Predicates.ResourceIDs[0] = "caller-changed"
	req.Projection.Fields[0] = AuditActorID
	if !reflect.DeepEqual(got.Predicates, want) || !slices.Equal(got.Projection.Fields, original.Projection.Fields) {
		t.Fatal("caller mutation changed the owned normalized request")
	}
}

func TestNormalizeAuditSearchAcceptsEachExactPredicateFamilyAndBound(t *testing.T) {
	for _, family := range []string{"event", "actor", "subject", "resource"} {
		t.Run(family, func(t *testing.T) {
			for _, size := range []int{1, 64} {
				req := auditSearchSpecRequest()
				values := make([]string, size)
				for i := range values {
					values[i] = fmt.Sprintf("value.%02d", size-i)
				}
				req.Predicates = auditSearchSpecFamily(family, values)
				if _, _, empty, err := normalizeAuditSearch(req); err != nil || empty {
					t.Fatal("bounded exact predicate family rejected", err)
				}
			}
			req := auditSearchSpecRequest()
			maximum := strings.Repeat("é", 256)
			if family == "event" {
				maximum = strings.Repeat("a", 128)
			}
			req.Predicates = auditSearchSpecFamily(family, []string{maximum})
			if _, _, _, err := normalizeAuditSearch(req); err != nil {
				t.Fatal("maximum byte length rejected", err)
			}
		})
	}
}

func TestNormalizeAuditSearchCanonicalizesAbsentPredicateFamilies(t *testing.T) {
	for _, family := range []string{"event", "actor", "subject", "resource"} {
		t.Run(family, func(t *testing.T) {
			req := auditSearchSpecRequest()
			req.Predicates = auditSearchSpecFamily(family, []string{"value"})
			want, _, _, err := normalizeAuditSearch(req)
			if err != nil {
				t.Fatal(err)
			}
			req.Predicates.EventTypes = append([]string{}, req.Predicates.EventTypes...)
			req.Predicates.ActorIDs = append([]identity.ActorID{}, req.Predicates.ActorIDs...)
			req.Predicates.SubjectIDs = append([]identity.UserID{}, req.Predicates.SubjectIDs...)
			req.Predicates.ResourceIDs = append([]string{}, req.Predicates.ResourceIDs...)
			got, _, _, err := normalizeAuditSearch(req)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("nil and explicitly empty families produced different normalized requests", err)
			}
		})
	}
}

func TestNormalizeAuditSearchRejectsMalformedAndDuplicatePredicates(t *testing.T) {
	req := auditSearchSpecRequest()
	req.Predicates = AuditIndexedPredicates{}
	auditSearchSpecRequireInvalid(t, req)
	for _, family := range []string{"event", "actor", "subject", "resource"} {
		t.Run(family, func(t *testing.T) {
			invalid := map[string][]string{
				"empty":        {""},
				"nul":          {"value\x00"},
				"newline":      {"value\n"},
				"tab":          {"value\t"},
				"control":      {"value\u0085"},
				"invalid-utf8": {"value\xff"},
				"duplicate":    {"value.a", "value.b", "value.a"},
				"oversized":    {strings.Repeat("é", 256) + "a"},
				"too-many":     make([]string, 65),
			}
			if family == "event" {
				invalid["uppercase"] = []string{"Event"}
				invalid["space"] = []string{"value "}
				invalid["slash"] = []string{"value/name"}
				invalid["unicode"] = []string{"événement"}
				invalid["oversized"] = []string{strings.Repeat("a", 129)}
			}
			for name, values := range invalid {
				t.Run(name, func(t *testing.T) {
					req := auditSearchSpecRequest()
					req.Predicates = auditSearchSpecFamily(family, values)
					auditSearchSpecRequireInvalid(t, req)
				})
			}
		})
	}
}

func TestNormalizeAuditSearchRejectsUnregisteredDuplicateOrUnboundedProjection(t *testing.T) {
	for name, fields := range map[string][]AuditFieldName{
		"absent":     nil,
		"empty":      {},
		"unknown":    {"payload.secret"},
		"empty-name": {""},
		"duplicate":  {AuditActorID, AuditSubjectID, AuditActorID},
		"too-many":   make([]AuditFieldName, 129),
	} {
		t.Run(name, func(t *testing.T) {
			req := auditSearchSpecRequest()
			req.Projection.Fields = fields
			auditSearchSpecRequireInvalid(t, req)
		})
	}
}

func TestNormalizeAuditSearchReusesAuditListInputAndRangeBounds(t *testing.T) {
	for name, change := range map[string]func(*AuditSearchRequest){
		"tenant":     func(r *AuditSearchRequest) { r.TenantID = "" },
		"from":       func(r *AuditSearchRequest) { r.From = time.Time{} },
		"to":         func(r *AuditSearchRequest) { r.To = time.Time{} },
		"non-UTC":    func(r *AuditSearchRequest) { r.From = r.From.In(time.FixedZone("other", 60)) },
		"reversed":   func(r *AuditSearchRequest) { r.To = r.From.Add(-1) },
		"wide":       func(r *AuditSearchRequest) { r.To = r.From.Add(31*24*time.Hour + 1) },
		"limit-zero": func(r *AuditSearchRequest) { r.Limit = 0 },
		"limit-high": func(r *AuditSearchRequest) { r.Limit = 501 },
		"cursor":     func(r *AuditSearchRequest) { r.Cursor = strings.Repeat("a", auditListCursorWireLimit+1) },
	} {
		t.Run(name, func(t *testing.T) {
			req := auditSearchSpecRequest()
			change(&req)
			auditSearchSpecRequireInvalid(t, req)
		})
	}
	req := auditSearchSpecRequest()
	req.To = req.From.Add(31 * 24 * time.Hour)
	req.Limit = 500
	req.Cursor = strings.Repeat("a", auditListCursorWireLimit)
	got, query, empty, err := normalizeAuditSearch(req)
	if err != nil || empty || query.Limit() != 500 || got.Cursor != req.Cursor {
		t.Fatal("valid boundary request rejected or cursor changed", err)
	}
}

func TestNormalizeAuditSearchRoundsRecordingTimesInwardAndPreservesEmptyRange(t *testing.T) {
	req := auditSearchSpecRequest()
	start := req.From
	req.From = start.Add(1)
	req.To = start.Add(2*time.Microsecond + 1)
	got, query, empty, err := normalizeAuditSearch(req)
	if err != nil || empty || !query.From().Equal(start.Add(time.Microsecond)) || !query.Through().Equal(start.Add(2*time.Microsecond)) ||
		!got.From.Equal(query.From()) || !got.To.Equal(query.Through()) || got.From.Location() != time.UTC || got.To.Location() != time.UTC {
		t.Fatal("request and native query disagree on inward UTC recording bounds", err)
	}
	req.To = req.From.Add(5)
	got, query, empty, err = normalizeAuditSearch(req)
	if err != nil || !empty || query.Valid() || !got.From.Equal(start.Add(time.Microsecond)) || !got.To.Equal(start) {
		t.Fatal("valid range with no representable recording instant was not retained", err)
	}
	req.Predicates = AuditIndexedPredicates{}
	auditSearchSpecRequireInvalid(t, req)
}

func auditSearchSpecRequest() AuditSearchRequest {
	start := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
	return AuditSearchRequest{
		TenantID: "tenant-a", From: start, To: start.Add(time.Hour), Limit: 1,
		Predicates: AuditIndexedPredicates{EventTypes: []string{"user.created"}},
		Projection: AuditProjectionSpec{Fields: []AuditFieldName{AuditActorID}},
	}
}

func auditSearchSpecFamily(family string, values []string) AuditIndexedPredicates {
	var predicates AuditIndexedPredicates
	switch family {
	case "event":
		predicates.EventTypes = slices.Clone(values)
	case "actor":
		for _, value := range values {
			predicates.ActorIDs = append(predicates.ActorIDs, identity.ActorID(value))
		}
	case "subject":
		for _, value := range values {
			predicates.SubjectIDs = append(predicates.SubjectIDs, identity.UserID(value))
		}
	case "resource":
		predicates.ResourceIDs = slices.Clone(values)
	}
	return predicates
}

func auditSearchSpecRequireInvalid(t *testing.T, req AuditSearchRequest) {
	t.Helper()
	got, query, empty, err := normalizeAuditSearch(req)
	if _, ok := errors.AsType[identity.InvalidInputError](err); !ok {
		t.Fatal("malformed search did not return typed invalid input")
	}
	if !reflect.DeepEqual(got, AuditSearchRequest{}) || query.Valid() || empty {
		t.Fatal("invalid search returned partial usable normalization")
	}
}
