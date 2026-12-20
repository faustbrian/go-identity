package identity

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
)

func deletionIntent() DeletionRequestCommandSpec {
	return DeletionRequestCommandSpec{Binding: CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant", UserID: "user", ActorID: "user", ActorKind: authorization.SubjectUser,
		OperationID: DeletionRequestOperation, SchemaID: DeletionRequestSchema, SchemaVersion: 1, PolicyID: "policy", PolicyVersion: 1, CorrelationID: "request"},
		ExpectedUserVersion: 1, ExpectedAuthorityVersion: 2, ExpectedPrivacyEpoch: 3, ExpectedLegalHoldVersion: 1,
		SessionID: "session", SessionVersion: 1, RetentionPolicyVersion: 1, ConsumerManifestSHA256: [32]byte{1}}
}

func TestDeletionRequestOwnsExactSelfIntent(t *testing.T) {
	spec := deletionIntent()
	command, err := NewDeletionRequestCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := command.RequestDeletion()
	if !ok || got != spec {
		t.Fatal("request lost frozen intent")
	}
	for _, change := range []func(*DeletionRequestCommandSpec){
		func(s *DeletionRequestCommandSpec) { s.Binding.ActorID = "other" },
		func(s *DeletionRequestCommandSpec) { s.Binding.OperationID = DeletionConfirmOperation },
		func(s *DeletionRequestCommandSpec) { s.ExpectedPrivacyEpoch = ^uint64(0) },
		func(s *DeletionRequestCommandSpec) { s.SessionVersion = 0 },
		func(s *DeletionRequestCommandSpec) { s.ConsumerManifestSHA256 = [32]byte{} },
	} {
		bad := spec
		change(&bad)
		if _, err := NewDeletionRequestCommand(bad); err == nil {
			t.Fatal("invalid self deletion admitted")
		}
	}
	consumers := DeletionConsumers()
	if len(consumers) != 29 || consumers[12] != "identity/apikey" || consumers[21] != "oauth-server/device" {
		t.Fatalf("wrong deletion manifest: %v", consumers)
	}
	consumers[0] = "changed"
	if DeletionConsumers()[0] != "identity/session" {
		t.Fatal("manifest is mutable")
	}
}

func TestDeletionPendingReceiptCannotClaimCompletion(t *testing.T) {
	spec := deletionIntent()
	binding := spec.Binding
	binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
	binding.OperationID, binding.SchemaID = DeletionConfirmOperation, DeletionConfirmSchema
	r := CommandResult{Binding: binding, Outcome: CommitOutcomeCommitted, AuditEventID: "audit", Deletion: &DeletionReceipt{
		RequestCommandID: spec.Binding.CommandID, PreviousUserVersion: 1, UserVersion: 2,
		PreviousAuthorityVersion: 2, AuthorityVersion: 3, PreviousPrivacyEpoch: 3, PrivacyEpoch: 4,
		CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1, Status: RevocationPending, ManifestVersion: DeletionManifestVersion,
		ConsumerManifestSHA256: spec.ConsumerManifestSHA256,
	}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	r.Deletion.Status = RevocationCompleted
	if err := r.Validate(); err == nil {
		t.Fatal("admission falsely reported deletion completion")
	}
}
