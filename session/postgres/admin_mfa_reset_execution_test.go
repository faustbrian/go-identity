package postgres

import (
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestAdminMFAResetResultRequiresOwnCommittedCascadeAndGeneration(t *testing.T) {
	b := identity.CommandBinding{
		CommandID: "AAAAAAAAAAAAAAAAAAAAAQ", TenantID: "tenant", UserID: "target", ActorID: "admin",
		ActorKind: authorization.SubjectUser, OperationID: adminMFAResetAction, SchemaID: "mfa-admin-reset",
		SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "reset-request", RecordID: "target",
	}
	q := (&adminMFAResetPhase{binding: b}).query()
	result := identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audit-event",
		Feature: &identity.FeatureReceipt{Operation: adminMFAResetRegistration().Operation, BeforeVersion: 3, AfterVersion: 4},
		Cascade: &identity.LifecycleCascadeAdmission{
			CascadeID: "AAAAAAAAAAAAAAAAAAAABQ", Generation: 1, Kind: identity.FactorResetCascade, TenantID: b.TenantID, UserID: b.UserID,
			AuthorityVersion: 4, ManifestVersion: "identity-lifecycle-consumers-v1", Status: identity.RevocationPending,
		},
	}
	for _, owner := range identity.FactorResetConsumers() {
		result.Cascade.Owners = append(result.Cascade.Owners, identity.RevocationOwnerReceipt{Owner: owner, Status: identity.RevocationPending})
	}
	mapped, err := adminMFAResetResult(q, result, nil)
	if err != nil || mapped.Outcome != identity.CommitOutcomeCommitted || mapped.AuthorityVersion != 4 {
		t.Fatal("original committed reset was not mapped", err)
	}
	invalid := result
	invalid.Cascade = nil
	if mapped, err = adminMFAResetResult(q, invalid, nil); mapped.AuthorityVersion != 0 || !errors.Is(err, identity.UnknownCommitError{CommandID: q.CommandID}) {
		t.Fatal("mapped a committed reset without its original cascade", err)
	}
	wrong := q
	wrong.ActorID = "another"
	if mapped, err = adminMFAResetResult(wrong, result, nil); mapped.AuthorityVersion != 0 || !errors.Is(err, identity.UnknownCommitError{CommandID: q.CommandID}) {
		t.Fatal("mapped another actor's historical reset", err)
	}
}
