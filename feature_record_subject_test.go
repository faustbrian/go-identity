package identity_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func recordSubjectFeatureSpec() identity.FeatureCommandSpec {
	return identity.FeatureCommandSpec{
		Operation: identity.FeatureOperation{
			Owner: "sso", OperationID: "identity.sso.directory-sync.finish-source-pass",
			SchemaID: "sso-directory-sync-source-pass-finish-v1", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectRecord,
		},
		Binding: identity.CommandBinding{
			CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant",
			ActorID: "directory-sync-service", ActorKind: authorization.SubjectServiceAccount,
			OperationID: "identity.sso.directory-sync.finish-source-pass", PolicyID: "directory-sync", PolicyVersion: 1,
			SchemaID: "sso-directory-sync-source-pass-finish-v1", SchemaVersion: 1,
			CorrelationID: "correlation", RecordID: "source-pass-generation",
		},
	}
}

func TestFeatureRecordSubjectPreservesGenerationWithoutInventingUser(t *testing.T) {
	spec := recordSubjectFeatureSpec()
	if spec.Operation != identity.SSODirectorySyncSourcePassFinishOperation() {
		t.Fatal("public finish descriptor changed")
	}
	command, err := identity.NewFeatureCommand(spec)
	if err != nil {
		t.Fatal("explicit generation subject rejected", err)
	}
	got, ok := command.Feature()
	if !ok || got.Binding != spec.Binding || got.Operation != spec.Operation || got.Binding.UserID != "" || got.Binding.AnonymousFlowID != "" {
		t.Fatal("generation, actor or subject namespace changed")
	}
	spec.Binding.RecordID = "other-generation"
	spec.Binding.ActorID = "other-service"
	again, _ := command.Feature()
	if again.Binding != got.Binding {
		t.Fatal("caller changed frozen generation or service actor")
	}
	wire, err := json.Marshal(got.Operation)
	if err != nil || !strings.Contains(string(wire), "SubjectRequirement") {
		t.Fatal("explicit record subject was silently serialized as legacy user", err)
	}
}

func TestFeatureRecordSubjectFinishesOnlyAnExistingGeneration(t *testing.T) {
	op := recordSubjectFeatureSpec().Operation
	if op.ValidateRecordVersions(0, 1) == nil || op.ValidateRecordVersions(1, 1) == nil || op.ValidateRecordVersions(1, 3) == nil {
		t.Fatal("finish authorized creation or a nonsequential version")
	}
	if err := op.ValidateRecordVersions(1, 2); err != nil {
		t.Fatal("finish rejected the next existing generation version", err)
	}
}

func TestFeatureRecordSubjectRequiresExactNativeSchemaAndServiceActor(t *testing.T) {
	for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
		"user target":        func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "creator-user" },
		"flow target":        func(s *identity.FeatureCommandSpec) { s.Binding.AnonymousFlowID = "flow" },
		"missing tenant":     func(s *identity.FeatureCommandSpec) { s.Binding.TenantID = "" },
		"missing generation": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "" },
		"invalid generation": func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "bad generation" },
		"missing actor":      func(s *identity.FeatureCommandSpec) { s.Binding.ActorID = "" },
		"human actor":        func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectUser },
		"API key actor":      func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectAPIKey },
		"omitted record": func(s *identity.FeatureCommandSpec) {
			s.Operation.RecordRequirement, s.Binding.RecordID = identity.FeatureRecordOmitted, ""
		},
		"foreign owner": func(s *identity.FeatureCommandSpec) { s.Operation.Owner = "other" },
		"other operation": func(s *identity.FeatureCommandSpec) {
			s.Operation.OperationID, s.Binding.OperationID = "identity.sso.other", "identity.sso.other"
		},
		"other schema": func(s *identity.FeatureCommandSpec) {
			s.Operation.SchemaID, s.Binding.SchemaID = "other-schema", "other-schema"
		},
		"other schema version": func(s *identity.FeatureCommandSpec) {
			s.Operation.SchemaVersion, s.Binding.SchemaVersion = 2, 2
		},
		"implicit user subject": func(s *identity.FeatureCommandSpec) { s.Operation.SubjectRequirement = identity.FeatureSubjectUser },
		"implicit flow subject": func(s *identity.FeatureCommandSpec) {
			s.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		},
		"deployment operation": func(s *identity.FeatureCommandSpec) {
			s.Operation.OperationID, s.Binding.OperationID = identity.GlobalAuthorityAdvanceOperation, identity.GlobalAuthorityAdvanceOperation
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := recordSubjectFeatureSpec()
			mutate(&changed)
			if _, err := identity.NewFeatureCommand(changed); err == nil {
				t.Fatal("record subject admitted an invalid or substituted scope")
			}
		})
	}
}

func TestFeatureRecordSubjectReceiptsRetainGenerationAndSafeOutcomes(t *testing.T) {
	spec := recordSubjectFeatureSpec()
	for _, outcome := range []identity.CommitOutcome{
		identity.CommitOutcomeCommitted, identity.CommitOutcomeNotCommitted, identity.CommitOutcomeUnknown, identity.CommitOutcomeConflict,
	} {
		receipt := identity.CommandResult{Binding: spec.Binding, Outcome: outcome, Feature: &identity.FeatureReceipt{Operation: spec.Operation}}
		if outcome == identity.CommitOutcomeCommitted {
			receipt.AuditEventID = "generation-audit"
			receipt.Feature.BeforeVersion, receipt.Feature.AfterVersion = 1, 2
		}
		if err := receipt.Validate(); err != nil {
			t.Fatalf("generation receipt outcome %v rejected: %v", outcome, err)
		}
		if receipt.User != (identity.User{}) || receipt.Binding.UserID != "" || receipt.Binding.AnonymousFlowID != "" || receipt.GlobalAuthorityAdvance != nil {
			t.Fatal("generation receipt acquired user or deployment authority")
		}
		bad := receipt
		bad.Binding.UserID = "creator-user"
		if bad.Validate() == nil {
			t.Fatal("generation receipt accepted a substituted user")
		}
		if outcome != identity.CommitOutcomeCommitted {
			bad = receipt
			feature := *receipt.Feature
			feature.BeforeVersion, feature.AfterVersion = 1, 2
			bad.Feature = &feature
			if bad.Validate() == nil {
				t.Fatal("noncommitted generation receipt exposed committed versions")
			}
		}
	}
}
