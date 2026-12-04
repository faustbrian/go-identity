package reference

import (
	"bytes"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestAuditInvestigationIntentSealsExactQueryAndScope(t *testing.T) {
	key := [32]byte{0x3c}
	start := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	intent := auditInvestigationIntent{
		Operation: auditSearchAction, PolicyVersion: 4, AuthorizedAt: start, Reason: "investigate",
		Query: AuditSearchRequest{
			TenantID: "tenant-1", From: start, To: start.Add(time.Hour), Limit: 30,
			Predicates: AuditIndexedPredicates{
				EventTypes:  []string{"identity.user.create"},
				ResourceIDs: []string{"Private-investigation-predicate-That-Must-Remain-Sealed", "Account-É"},
			},
			Projection: AuditProjectionSpec{Fields: []AuditFieldName{AuditResourceID, AuditActorID}},
		},
	}
	digest, err := auditInvestigationQueryDigest(key, intent)
	if err != nil {
		t.Fatal(err)
	}
	binding := auditInvestigationBinding{TenantID: "tenant-1", Investigator: "user-1", InvestigationID: "investigation-1", AuditRecordID: "record-1", QueryDigest: digest}
	sealed, err := sealAuditInvestigationIntent(key, binding, intent)
	if err != nil || len(sealed) == 0 || bytes.Contains(sealed, []byte(intent.Query.Predicates.ResourceIDs[0])) {
		t.Fatal("investigation query was not sealed", err)
	}
	opened, err := openAuditInvestigationIntent(key, binding, sealed)
	if err != nil {
		t.Fatal(err)
	}
	want := intent
	want.Query.Predicates.ResourceIDs = []string{"Account-É", "Private-investigation-predicate-That-Must-Remain-Sealed"}
	if !reflect.DeepEqual(opened, want) {
		t.Fatal("recovered investigation changed normalized query intent")
	}

	for name, change := range map[string]func(*auditInvestigationBinding){
		"wrong tenant":          func(in *auditInvestigationBinding) { in.TenantID = "tenant-2" },
		"wrong actor":           func(in *auditInvestigationBinding) { in.Investigator = "user-2" },
		"wrong investigation":   func(in *auditInvestigationBinding) { in.InvestigationID = "investigation-2" },
		"wrong protected event": func(in *auditInvestigationBinding) { in.AuditRecordID = "record-2" },
		"wrong query":           func(in *auditInvestigationBinding) { in.QueryDigest[0] ^= 0x80 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := binding
			change(&changed)
			if got, err := openAuditInvestigationIntent(key, changed, sealed); err == nil || got.Operation != "" {
				t.Fatal("nonmatching binding disclosed query intent")
			}
		})
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	if _, err := openAuditInvestigationIntent(key, binding, tampered); err == nil {
		t.Fatal("tampered descriptor was accepted")
	}
	if _, err := openAuditInvestigationIntent([32]byte{1}, binding, sealed); err == nil {
		t.Fatal("another deployment key opened investigation intent")
	}
	changed := intent
	changed.Query.Predicates.ResourceIDs = []string{"different"}
	if _, err := sealAuditInvestigationIntent(key, binding, changed); err == nil {
		t.Fatal("different query was sealed under the original intent digest")
	}
}

func TestAuditInvestigationIntentUsesDistinctListScopeAndRetainsEmptyRanges(t *testing.T) {
	key := [32]byte{0x19}
	timestamp := time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC)
	intent := auditInvestigationIntent{
		Operation: auditListAction, PolicyVersion: 9, AuthorizedAt: timestamp, Reason: "reviewed",
		Query: AuditSearchRequest{
			TenantID: "tenant-A", From: timestamp.Add(time.Nanosecond), To: timestamp.Add(5 * time.Nanosecond), Limit: 1,
			Projection: AuditProjectionSpec{Fields: []AuditFieldName{AuditActorID, AuditSubjectID}},
		},
	}
	digest, err := auditInvestigationQueryDigest(key, intent)
	if err != nil || digest == ([32]byte{}) {
		t.Fatal("an authorized empty list range could not identify its intent", err)
	}
	binding := auditInvestigationBinding{TenantID: "tenant-A", Investigator: "investigator", InvestigationID: "intent-1", AuditRecordID: "event-1", QueryDigest: digest}
	sealed, err := sealAuditInvestigationIntent(key, binding, intent)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := openAuditInvestigationIntent(key, binding, sealed)
	if err != nil || !opened.Query.From.Equal(intent.Query.From) || !opened.Query.To.Equal(intent.Query.To) {
		t.Fatal("empty microsecond range became another query on open", err)
	}
	intent.Query.Cursor = "alc2.existing-page"
	if _, err := sealAuditInvestigationIntent(key, binding, intent); err == nil {
		t.Fatal("an original page continuation was treated as durable export intent")
	}
	intent.Query.Cursor = ""
	intent.Query.Predicates.ActorIDs = []identity.ActorID{"new-filter"}
	if _, err := sealAuditInvestigationIntent(key, binding, intent); err == nil {
		t.Fatal("a filtered search was accepted as an unfiltered investigation list")
	}
}
