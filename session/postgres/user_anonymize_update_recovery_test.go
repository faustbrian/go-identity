package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
)

func TestDisposedUpdateEvidenceRequiresExactBindingAndBothAbsentSnapshots(t *testing.T) {
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := session.UpdateOperation()
	binding := identity.CommandBinding{CommandID: commandID, TenantID: "tenant-a", UserID: "subject-a", ActorID: "subject-a",
		ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion,
		RecordID: "known-session", PolicyID: "update-policy", PolicyVersion: 1}
	transition := kernel.LifecyclePlan{BeforeVersion: 7, AfterVersion: 8}
	_, digest := updateEvidence(binding, transition)
	source, successor, intent, label := [32]byte{1}, [32]byte{2}, [32]byte{3}, [32]byte{4}
	row := retainedUpdateRow{purpose: op.OperationID, user: "subject-a", id: "known-session", family: "known-family", before: "7", after: "8",
		binding: digest[:], sourceHash: source[:], successorHash: successor[:], intent: intent[:], label: label[:]}
	for _, tc := range []struct {
		name   string
		change func(*retainedUpdateRow)
	}{
		{"same command", nil},
		{"source still present", func(row *retainedUpdateRow) { row.sourceBytes = []byte(`{}`) }},
		{"successor still present", func(row *retainedUpdateRow) { row.successorBytes = []byte(`{}`) }},
		{"wrong subject", func(row *retainedUpdateRow) { row.user = "subject-b" }},
		{"wrong session", func(row *retainedUpdateRow) { row.id = "another-session" }},
		{"wrong version", func(row *retainedUpdateRow) { row.after = "9" }},
		{"different binding", func(row *retainedUpdateRow) { row.binding = source[:] }},
		{"truncated source digest", func(row *retainedUpdateRow) { row.sourceHash = source[:31] }},
		{"zero successor digest", func(row *retainedUpdateRow) { row.successorHash = make([]byte, 32) }},
		{"missing intent digest", func(row *retainedUpdateRow) { row.intent = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := row
			if tc.change != nil {
				tc.change(&candidate)
			}
			got, err := candidate.disposedEvidence(binding, transition)
			if tc.change != nil {
				if err == nil || got != (retainedUpdate{}) {
					t.Fatal("mismatched disposition produced recoverable evidence", err)
				}
				return
			}
			want := retainedUpdate{disposed: true, family: "known-family", sourceHash: source, successorHash: successor, intent: intent, label: label}
			if err != nil || got != want {
				t.Fatal("disposed evidence did not keep exact scalar custody and omit both payloads", err)
			}
		})
	}
}
