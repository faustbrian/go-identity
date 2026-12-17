package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestAdminMFARecoveryIssueResultRequiresExactUnchangedCommittedReceipt(t *testing.T) {
	op := adminMFARecoveryIssueRegistration().Operation
	binding := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAABQ", TenantID: "tenant", UserID: "target", ActorID: "admin", ActorKind: authorization.SubjectUser,
		RecordID: "target", OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		PolicyID: "recovery", PolicyVersion: 1, CorrelationID: "AAAAAAAAAAAAAAAAAAAABQ",
	}
	good := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "original-audit",
		Feature: &identity.FeatureReceipt{Operation: op, BeforeVersion: 5, AfterVersion: 5}}
	if result, err := adminMFARecoveryIssueResult(binding, 5, good, nil); err != nil || result.Binding != binding || *result.Feature != *good.Feature {
		t.Fatal("exact receipt lost", err)
	}
	for name, modify := range map[string]func(*identity.CommandResult){
		"wrong target":        func(r *identity.CommandResult) { r.Binding.UserID = "other" },
		"wrong version":       func(r *identity.CommandResult) { r.Feature.BeforeVersion++; r.Feature.AfterVersion++ },
		"generation advanced": func(r *identity.CommandResult) { r.Feature.AfterVersion++ },
		"no audit":            func(r *identity.CommandResult) { r.AuditEventID = "" },
	} {
		t.Run(name, func(t *testing.T) {
			changed := good
			feature := *changed.Feature
			changed.Feature = &feature
			modify(&changed)
			var unknown identity.UnknownCommitError
			if got, err := adminMFARecoveryIssueResult(binding, 5, changed, nil); got != (identity.CommandResult{}) || !errors.As(err, &unknown) {
				t.Fatal("invalid receipt reported issuance", err)
			}
		})
	}
}
