package postgres

import (
	"bytes"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestGlobalAuthorityAdvanceJournalBindsExactIntent(t *testing.T) {
	binding := identity.CommandBinding{
		CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "control-plane",
		ActorID: "authority-operator", ActorKind: authorization.SubjectServiceAccount,
		OperationID: identity.GlobalAuthorityAdvanceOperation, SchemaID: identity.GlobalAuthorityAdvanceSchema,
		SchemaVersion: 1, PolicyID: "deployment-operator", PolicyVersion: 4, CorrelationID: "global-logout",
		RecordID: "deployment-a",
	}
	spec := identity.GlobalAuthorityAdvanceCommandSpec{Binding: binding, ExpectedVersion: 1<<63 + 1, Reason: identity.GlobalAuthorityLogout, ConsumerManifestSHA256: [32]byte{1}}
	claim := func(s identity.GlobalAuthorityAdvanceCommandSpec) claimRequest {
		t.Helper()
		c, err := identity.NewGlobalAuthorityAdvanceCommand(s)
		if err != nil {
			t.Fatalf("construct closed command: %v", err)
		}
		q, err := prepareClaim(c, [32]byte{1})
		if err != nil {
			t.Fatalf("map closed command into the existing journal: %v", err)
		}
		return q
	}
	q := claim(spec)
	for _, change := range []func(*identity.GlobalAuthorityAdvanceCommandSpec){
		func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.ExpectedVersion++ },
		func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.Reason = identity.GlobalAuthorityCompromise },
		func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.Binding.RecordID = "deployment-b" },
		func(s *identity.GlobalAuthorityAdvanceCommandSpec) { s.ConsumerManifestSHA256[0]++ },
	} {
		other := spec
		change(&other)
		if bytes.Equal(claim(other).canonical, q.canonical) {
			t.Fatal("different deployment, expected epoch, reason or consumer snapshot accepted as the original intent")
		}
	}
	r := identity.CommandResult{
		Binding: binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "audited-epoch-advance",
		GlobalAuthorityAdvance: &identity.GlobalAuthorityAdvanceReceipt{
			BeforeVersion: spec.ExpectedVersion, AfterVersion: spec.ExpectedVersion + 1, CascadeID: "AgICAgICAgICAgICAgICAg",
			Generation: 1, Status: identity.RevocationPending, ManifestVersion: "identity-lifecycle-consumers-v1",
		},
	}
	encoded, err := encodeJournalResult(q, r)
	if err != nil {
		t.Fatalf("encode exact receipt: %v", err)
	}
	got, err := decodeJournalResult(q, encoded)
	if err != nil || got.Binding != binding || got.GlobalAuthorityAdvance == nil || *got.GlobalAuthorityAdvance != *r.GlobalAuthorityAdvance {
		t.Fatal("journal did not preserve the exact full-width receipt")
	}
	other := spec
	other.ExpectedVersion++
	if _, err := decodeJournalResult(claim(other), encoded); err == nil {
		t.Fatal("journal accepted a valid receipt for a different starting epoch")
	}
}
