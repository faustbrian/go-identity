package identity_test

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func pageAdvanceFeatureSpec() identity.FeatureCommandSpec {
	s := recordSubjectFeatureSpec()
	s.Operation.OperationID = "identity.sso.directory-sync.advance-source-pass"
	s.Operation.SchemaID = "sso-directory-sync-source-pass-advance-v1"
	s.Binding.OperationID, s.Binding.SchemaID = s.Operation.OperationID, s.Operation.SchemaID
	return s
}

func TestFeatureRecordPageAdvanceRetainsGenerationAndServiceActor(t *testing.T) {
	s := pageAdvanceFeatureSpec()
	command, err := identity.NewFeatureCommand(s)
	if err != nil {
		t.Fatal("nonterminal generation advancement rejected", err)
	}
	got, ok := command.Feature()
	if !ok || got.Binding != s.Binding || got.Operation != s.Operation {
		t.Fatal("page advancement changed exact generation, actor or schema")
	}
	if err := s.Operation.ValidateRecordVersions(1, 2); err != nil {
		t.Fatal("page advancement rejected sequential existing generation", err)
	}
	for _, versions := range [][2]uint64{{0, 1}, {1, 1}, {1, 3}, {^uint64(0), 0}} {
		if s.Operation.ValidateRecordVersions(versions[0], versions[1]) == nil {
			t.Fatal("page advancement admitted creation, no version progress or overflow")
		}
	}
	receipt := identity.CommandResult{Binding: s.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "page-audit", Feature: &identity.FeatureReceipt{Operation: s.Operation, BeforeVersion: 1, AfterVersion: 2}}
	if err := receipt.Validate(); err != nil || receipt.User != (identity.User{}) {
		t.Fatal("page advancement receipt lost record-only subject", err)
	}
}

func TestFeatureRecordPageAdvanceRejectsSubstitutedScope(t *testing.T) {
	for name, mutate := range map[string]func(*identity.FeatureCommandSpec){
		"human":         func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectUser },
		"API key":       func(s *identity.FeatureCommandSpec) { s.Binding.ActorKind = authorization.SubjectAPIKey },
		"user target":   func(s *identity.FeatureCommandSpec) { s.Binding.UserID = "initiating-user" },
		"flow target":   func(s *identity.FeatureCommandSpec) { s.Binding.AnonymousFlowID = "flow" },
		"no record":     func(s *identity.FeatureCommandSpec) { s.Binding.RecordID = "" },
		"foreign owner": func(s *identity.FeatureCommandSpec) { s.Operation.Owner = "other" },
		"future schema": func(s *identity.FeatureCommandSpec) { s.Operation.SchemaVersion++; s.Binding.SchemaVersion++ },
		"finish schema": func(s *identity.FeatureCommandSpec) {
			s.Operation.SchemaID = "sso-directory-sync-source-pass-finish-v1"
			s.Binding.SchemaID = s.Operation.SchemaID
		},
		"finish operation": func(s *identity.FeatureCommandSpec) {
			s.Operation.OperationID = "identity.sso.directory-sync.finish-source-pass"
			s.Binding.OperationID = s.Operation.OperationID
		},
		"user schema": func(s *identity.FeatureCommandSpec) {
			s.Operation.SubjectRequirement = identity.FeatureSubjectUser
			s.Binding.UserID = "user"
		},
		"unchanged version policy": func(s *identity.FeatureCommandSpec) {
			s.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := pageAdvanceFeatureSpec()
			mutate(&s)
			if _, err := identity.NewFeatureCommand(s); err == nil {
				t.Fatal("page advancement admitted substituted record scope")
			}
		})
	}
}
