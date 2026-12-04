package reference

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestAuditSearchRejectsInvalidRequestBeforeOpeningFeature(t *testing.T) {
	got, err := (AuditInvestigator{}).AuditSearch(t.Context(), AuditSearchRequest{})
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "audit_search_query" ||
		got.Records != nil || got.NextCursor != "" || got.QueryDigest != ([32]byte{}) {
		t.Fatal("invalid audit search reached feature state or returned a partial page")
	}
}

func TestAuditSearchDigestBindsSemanticQueryNotCursor(t *testing.T) {
	from := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	req := AuditSearchRequest{
		TenantID: "tenant-1", From: from, To: from.Add(time.Hour), Limit: 5,
		Predicates: AuditIndexedPredicates{EventTypes: []string{"user.read", "account.read"}, ResourceIDs: []string{"resource-1"}},
		Projection: AuditProjectionSpec{Fields: []AuditFieldName{AuditResourceID, AuditActorID}},
	}
	digest := func(key [32]byte, input AuditSearchRequest) [32]byte {
		t.Helper()
		normalized, _, _, err := normalizeAuditSearch(input)
		if err != nil {
			t.Fatal("normalize search intent", err)
		}
		got, err := auditSearchQueryDigest(key, normalized)
		if err != nil {
			t.Fatal("digest normalized search intent", err)
		}
		return got
	}
	key := [32]byte{0x07}
	want := digest(key, req)
	equivalent := req
	equivalent.Predicates.EventTypes = []string{"account.read", "user.read"}
	equivalent.Cursor = "alc2.opaque"
	if got := digest(key, equivalent); got != want || got == ([32]byte{}) {
		t.Fatal("equivalent intent or continuation changed the query digest")
	}
	for name, change := range map[string]func(*AuditSearchRequest){
		"tenant": func(input *AuditSearchRequest) { input.TenantID = "tenant-2" },
		"bound":  func(input *AuditSearchRequest) { input.To = from.Add(time.Minute) },
		"limit":  func(input *AuditSearchRequest) { input.Limit++ },
		"field order": func(input *AuditSearchRequest) {
			input.Projection.Fields = []AuditFieldName{AuditActorID, AuditResourceID}
		},
		"target": func(input *AuditSearchRequest) { input.Predicates.ResourceIDs = []string{"resource-2"} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := req
			change(&changed)
			if digest(key, changed) == want {
				t.Fatal("changed search intent reused the digest")
			}
		})
	}
	if digest([32]byte{0x04}, req) == want {
		t.Fatal("a different deployment digest key reused the original query digest")
	}
}

func FuzzAuditSearchExactPredicate(f *testing.F) {
	f.Add("identity.session.create", "resource-ä")
	f.Add("identity.session.create", "resource\x00")
	f.Add("Identity/Session", "resource")
	f.Add("identity.session.create", "\xff")
	from := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, event, resource string) {
		if len(event) > 1024 || len(resource) > 1024 {
			return
		}
		req := AuditSearchRequest{
			TenantID: "tenant-1", From: from, To: from.Add(time.Hour), Limit: 5,
			Predicates: AuditIndexedPredicates{EventTypes: []string{event}, ResourceIDs: []string{resource}},
			Projection: AuditProjectionSpec{Fields: []AuditFieldName{AuditResourceID}},
		}
		normalized, query, empty, err := normalizeAuditSearch(req)
		if err != nil {
			if query.Valid() || normalized.TenantID != "" {
				t.Fatal("invalid predicates escaped into the normalized query")
			}
			return
		}
		if empty || !query.Valid() || len(normalized.Predicates.EventTypes) != 1 || len(normalized.Predicates.ResourceIDs) != 1 ||
			normalized.Predicates.EventTypes[0] != event || normalized.Predicates.ResourceIDs[0] != resource {
			t.Fatal("accepted exact predicates were lost or transformed")
		}
		key := [32]byte{0x07}
		first, err := auditSearchQueryDigest(key, normalized)
		if err != nil || first == ([32]byte{}) {
			t.Fatal("accepted predicates could not bind a query")
		}
		normalized.Cursor = "alc2.opaque"
		next, err := auditSearchQueryDigest(key, normalized)
		if err != nil || next != first {
			t.Fatal("continuation changed the digest of accepted exact predicates")
		}
	})
}
