package identity_test

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func deploymentAdvanceSpec() identity.GlobalAuthorityAdvanceCommandSpec {
	return identity.GlobalAuthorityAdvanceCommandSpec{
		Binding: identity.CommandBinding{
			CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "control-plane",
			ActorID: "authority-operator", ActorKind: authorization.SubjectServiceAccount,
			OperationID: identity.GlobalAuthorityAdvanceOperation, SchemaID: identity.GlobalAuthorityAdvanceSchema, SchemaVersion: 1,
			PolicyID: "deployment-operator", PolicyVersion: 4, CorrelationID: "global-logout",
			RecordID: "deployment-a",
		},
		ExpectedVersion:        18,
		Reason:                 identity.GlobalAuthorityLogout,
		ConsumerManifestSHA256: [32]byte{1},
	}
}

func TestGlobalAuthorityAdvanceCommandTargetsOnlyADeployment(t *testing.T) {
	spec := deploymentAdvanceSpec()
	command, err := identity.NewGlobalAuthorityAdvanceCommand(spec)
	if err != nil {
		t.Fatalf("valid deployment advance was rejected: %v", err)
	}
	got, ok := command.GlobalAuthorityAdvance()
	if !ok || got != spec || got.Binding.UserID != "" || got.Binding.AnonymousFlowID != "" {
		t.Fatal("operator, deployment record, or immutable authority intent was lost")
	}
	spec.ExpectedVersion++
	if again, _ := command.GlobalAuthorityAdvance(); again.ExpectedVersion != 18 {
		t.Fatal("the command changed when the caller reassigned its input")
	}
	for _, subject := range []struct {
		name   string
		change func(*identity.GlobalAuthorityAdvanceCommandSpec)
	}{
		{"tenant user", func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.Binding.ActorKind = authorization.SubjectUser }},
		{"API key", func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.Binding.ActorKind = authorization.SubjectAPIKey }},
		{"fabricated target user", func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.Binding.UserID = "other" }},
		{"fabricated anonymous subject", func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.Binding.AnonymousFlowID = "other" }},
		{"missing deployment", func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.Binding.RecordID = "" }},
		{"unspecified epoch", func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.ExpectedVersion = 0 }},
		{"overflow", func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.ExpectedVersion = ^uint64(0) }},
		{"unknown cause", func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.Reason = 0 }},
		{"unspecified consumers", func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.ConsumerManifestSHA256 = [32]byte{} }},
	} {
		t.Run(subject.name, func(t *testing.T) {
			candidate := deploymentAdvanceSpec()
			subject.change(&candidate)
			if invalid, err := identity.NewGlobalAuthorityAdvanceCommand(candidate); err == nil {
				if _, recognized := invalid.GlobalAuthorityAdvance(); recognized {
					t.Fatal("invalid input gained a deployment advance command")
				}
				t.Fatal("invalid input was reported as success")
			}
		})
	}
}

func TestGlobalAuthorityAdvanceReceiptCannotInventAStartingEpoch(t *testing.T) {
	binding := deploymentAdvanceSpec().Binding
	receipt := identity.CommandResult{
		Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audited-epoch-advance",
		GlobalAuthorityAdvance: &identity.GlobalAuthorityAdvanceReceipt{
			BeforeVersion: 18, AfterVersion: 19, CascadeID: "AgICAgICAgICAgICAgICAg",
			Generation: 1, Status: identity.RevocationPending, ManifestVersion: "identity-lifecycle-consumers-v1",
		},
	}
	if err := receipt.Validate(); err != nil {
		t.Fatalf("valid deployment advance receipt was rejected: %v", err)
	}
	for _, delta := range [][2]uint64{{0, 1}, {18, 18}, {18, 20}, {^uint64(0), 0}} {
		bad := receipt
		badAdvance := *receipt.GlobalAuthorityAdvance
		badAdvance.BeforeVersion, badAdvance.AfterVersion = delta[0], delta[1]
		bad.GlobalAuthorityAdvance = &badAdvance
		if bad.Validate() == nil {
			t.Fatal("deployment receipt accepted a missing, unchanged, skipped or overflowing epoch")
		}
	}
	bad := receipt
	badAdvance := *receipt.GlobalAuthorityAdvance
	badAdvance.Generation = 2
	bad.GlobalAuthorityAdvance = &badAdvance
	if bad.Validate() == nil {
		t.Fatal("initial admission claimed a later cascade generation")
	}
	bad = receipt
	bad.Outcome = identity.CommitOutcomeUnknown
	if bad.Validate() == nil {
		t.Fatal("ambiguous outcome exposed the committed epoch or cascade")
	}
	unknown := identity.CommandResult{Binding: binding, Outcome: identity.CommitOutcomeUnknown}
	if unknown.Validate() != nil {
		t.Fatal("unknown outcome cannot preserve the original deployment binding")
	}
	fake := identity.FeatureOperation{Owner: "identity/postgres", OperationID: binding.OperationID, SchemaID: binding.SchemaID, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if fake.Validate() == nil {
		t.Fatal("a generic feature used the kernel-owned deployment operation")
	}
}
