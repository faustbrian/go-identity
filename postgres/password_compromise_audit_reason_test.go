package postgres

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
)

type freeTextAuditStub struct{}

func (freeTextAuditStub) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "audit/postgres", ContractID: "audit.identity", Version: 1}
}
func (freeTextAuditStub) PersistAudits(context.Context, Work) error { return nil }
func (freeTextAuditStub) PersistsAuditFreeText()                    {}

// passwordCompromiseReasonWork is the Work of a native password compromise
// command carrying fields, with a free-text audit contributor when free.
func passwordCompromiseReasonWork(t *testing.T, contributor ContributorDescriptor, free bool, fields ...identity.FeatureField) Work {
	t.Helper()
	spec := featureCodecSpec()
	spec.Operation = identity.FeatureOperation{Owner: "identity/password", OperationID: identity.PasswordCompromiseOperationID, SchemaID: "identity.password.mark-compromised.admin-v1", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser, RecordRequirement: identity.FeatureRecordRequired}
	spec.Binding.OperationID, spec.Binding.SchemaID = spec.Operation.OperationID, spec.Operation.SchemaID
	spec.Fields = fields
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	registry := &contributorRegistryState{}
	if free {
		registry.entries = []registeredContributor{{descriptor: freeTextAuditStub{}.Descriptor(), contributor: freeTextAuditStub{}}}
	}
	return Work{state: &workState{binding: spec.Binding, feature: &FeatureRegistration{Contributor: contributor, Operation: spec.Operation}, auditReasonCommand: &command, registry: registry}}
}

func passwordCompromiseAuditRecord(t *testing.T, subject, reason string) audit.Record {
	t.Helper()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: "identity.password.mark_compromised", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "administrator"}, Subject: audit.SubjectInput{Type: subject, ID: "credential-1"}, Context: audit.ContextInput{TenantID: "tenant"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"retention.class": "protected", "admin.reason": reason}})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// TestPasswordCompromiseReasonIsOnlyErasableFreeText proves the operator's
// compromise reason reaches the audit only as the free-text reference, with
// its text staged for the erasable side store from the original command,
// and only beside a free-text audit contributor.
func TestPasswordCompromiseReasonIsOnlyErasableFreeText(t *testing.T) {
	native := ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
	reason := strings.Repeat("r", 1024)
	field := identity.FeatureField{Name: "admin.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: reason}}
	work := passwordCompromiseReasonWork(t, native, true, field)
	record := passwordCompromiseAuditRecord(t, "credential", AuditFreeTextReference)
	if !validAdminPasswordSetAuditAttribute(record, "credential", AuditFreeTextReference) || !validAdminPasswordSetStagedReason(work, AuditFreeTextReference) {
		t.Fatal("the compromise reason reference was refused")
	}
	free, err := stagedAuditFreeText(work, record)
	if err != nil || len(free) != 1 || free[0] != (AuditFreeText{Key: "admin.reason", SubjectID: work.state.binding.UserID, Text: reason}) {
		t.Fatal("the compromise reason was not staged as erasable free text", err, free)
	}
	if validAdminPasswordSetAuditAttribute(passwordCompromiseAuditRecord(t, "credential", reason), "credential", reason) {
		t.Fatal("the raw compromise reason was admitted as an audit attribute")
	}
	if validAdminPasswordSetAuditAttribute(passwordCompromiseAuditRecord(t, "user", AuditFreeTextReference), "user", AuditFreeTextReference) {
		t.Fatal("the compromise reason broadened to another audit subject")
	}
	for name, w := range map[string]Work{
		"no free-text contributor": passwordCompromiseReasonWork(t, native, false, field),
		"another contributor":      passwordCompromiseReasonWork(t, ContributorDescriptor{Owner: "identity/passkey/postgres", ContractID: "identity.password", Version: 1}, true, field),
		"no reason":                passwordCompromiseReasonWork(t, native, true),
		"a non-text reason":        passwordCompromiseReasonWork(t, native, true, identity.FeatureField{Name: "admin.reason", Value: identity.FeatureValue{Kind: identity.FeatureBool}}),
	} {
		if validAdminPasswordSetStagedReason(w, AuditFreeTextReference) {
			t.Fatal("a compromise reason was staged for", name)
		}
		if _, err := stagedAuditFreeText(w, record); err == nil {
			t.Fatal("free text was released for", name)
		}
	}
}

// TestPasswordCompromiseSuccessAuditCarriesOnlyTheReasonReference proves the
// kernel adds the free-text reference to the compromise success audit's
// attributes exactly when the command carries a reason and the composition
// stores free text, without changing the declared attributes it copies.
func TestPasswordCompromiseSuccessAuditCarriesOnlyTheReasonReference(t *testing.T) {
	native := ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
	field := identity.FeatureField{Name: "admin.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "leaked in a breach dump"}}
	declared := map[string]string{"feature.attribute": "value"}
	w := passwordCompromiseReasonWork(t, native, true, field)
	got, err := withPasswordCompromiseReasonReference(w, *w.state.auditReasonCommand, declared)
	if err != nil || len(got) != 2 || got["admin.reason"] != AuditFreeTextReference || got["feature.attribute"] != "value" || len(declared) != 1 {
		t.Fatal("the compromise success audit did not carry exactly the reason reference", got, declared, err)
	}
	for name, w := range map[string]Work{
		"no free-text contributor": passwordCompromiseReasonWork(t, native, false, field),
		"no reason":                passwordCompromiseReasonWork(t, native, true),
	} {
		if got, err := withPasswordCompromiseReasonReference(w, *w.state.auditReasonCommand, declared); err != nil || len(got) != 1 || got["admin.reason"] != "" {
			t.Fatal("the compromise success audit carried a reason reference with", name, got, err)
		}
	}
	// A carried reason the kernel cannot locate fails closed instead of
	// silently going unaudited.
	lost := passwordCompromiseReasonWork(t, native, true, field)
	command := *lost.state.auditReasonCommand
	lost.state.auditReasonCommand = nil
	if _, err := withPasswordCompromiseReasonReference(lost, command, declared); err == nil {
		t.Fatal("a carried compromise reason the kernel could not stage went unaudited")
	}
	invalid := passwordCompromiseReasonWork(t, native, true, identity.FeatureField{Name: "admin.reason", Value: identity.FeatureValue{Kind: identity.FeatureBool}})
	if _, err := withPasswordCompromiseReasonReference(invalid, *invalid.state.auditReasonCommand, declared); err == nil {
		t.Fatal("an invalid compromise reason went unaudited")
	}
}
