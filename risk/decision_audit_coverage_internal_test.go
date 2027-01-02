package risk

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

// An impersonated request's delegating actor is recorded on the decision
// event, taken from the request's attribution at preparation.
func TestDecisionAuditRecordsTheDelegatingActor(t *testing.T) {
	now := testContext().Now
	var records []audit.Record
	cfg := auditedConfig(t, &now, decisionSink(func(_ context.Context, r audit.Record) (audit.AppendResult, error) {
		records = append(records, r)
		return audit.AppendResult{RecordID: r.ID(), Status: audit.AppendAccepted}, nil
	}))
	e, err := NewEvaluator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	request := auditRequest(t)
	actor, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	delegator, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request.Attribution.Actor = audit.ActorInput{Kind: audit.ActorHuman, ID: string(actor), DelegatedBy: &audit.ActorInput{Kind: audit.ActorHuman, ID: string(delegator)}}
	request.Attribution.Subject, request.Attribution.SubjectID = identity.SecurityUser, string(actor)
	// A delegated actor is recorded only with its impersonation grant.
	request.Attribution.ImpersonationGrantID = string(delegator)
	if _, err := e.Evaluate(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Actor().DelegatedBy().ID() != string(delegator) {
		t.Fatal("the delegating actor was not recorded")
	}
}

// The profile preserver refuses a finished context and a record that was
// never redacted.
func TestDecisionProfilePreserverRefusesCancellationAndUnredactedRecords(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (decisionProfilePreserver{}).Redact(cancelled, audit.Record{}); !errors.Is(err, context.Canceled) {
		t.Fatal("a cancelled redaction succeeded", err)
	}
	if _, err := (decisionProfilePreserver{}).Redact(context.Background(), audit.Record{}); !errors.Is(err, ErrDecisionAuditUnavailable) {
		t.Fatal("an unredacted record was preserved", err)
	}
}
