package reference

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
)

func TestAuditGetProjectionDisclosesOnlyExactlyGrantedFields(t *testing.T) {
	now := time.Date(2026, 12, 4, 4, 50, 0, 0, time.UTC)
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	source, err := builder.Build(audit.RecordInput{
		OccurredAt: now, Action: "identity.session.create", Outcome: audit.OutcomeSucceeded,
		Actor:       audit.ActorInput{Kind: audit.ActorHuman, ID: "fixture-actor", DelegatedBy: &audit.ActorInput{Kind: audit.ActorHuman, ID: "excluded-delegator"}},
		Subject:     audit.SubjectInput{Type: "user", ID: "hidden-subject"},
		Context:     audit.ContextInput{TenantID: "tenant-a", TraceID: "excluded-trace"},
		Changes:     audit.ChangeSetInput{After: map[string]string{"sample": "excluded-change"}},
		Attributes:  map[string]string{"sample": "excluded-attribute"},
		Description: "excluded-description",
	})
	if err != nil {
		t.Fatal(err)
	}
	projection := projectAuditRecord(source, [2]bool{true, false})
	if string(projection.RecordID) != source.ID() || projection.TenantID != "tenant-a" || projection.EventType != source.Action() || !projection.OccurredAt.Equal(now) || len(projection.Fields) != 2 {
		t.Fatal("result does not preserve the exact allowed audit event metadata")
	}
	actor, subject := projection.Fields[0], projection.Fields[1]
	if actor.Name != "actor.id" || actor.Redacted || actor.Value.String != "fixture-actor" || subject.Name != "subject.id" || !subject.Redacted || subject.Value.String != "" {
		t.Fatal("projection did not independently enforce identifier grants")
	}
	wire, err := json.Marshal(projection)
	if err != nil || strings.Contains(string(wire), "excluded-") || strings.Contains(string(wire), "hidden-subject") {
		t.Fatal("projection serialized data outside its fixed field contract", err)
	}
	other := projectAuditRecord(source, [2]bool{false, true})
	if !other.Fields[0].Redacted || other.Fields[0].Value.String != "" || other.Fields[1].Redacted || other.Fields[1].Value.String != "hidden-subject" {
		t.Fatal("one field grant was reused for another field")
	}
}
