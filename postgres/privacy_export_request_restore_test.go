package postgres

import (
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func privacyRequestRestoreFixture(t *testing.T) (identity.PrivacyExportRequestCommand, identity.CommandResult, identity.PrivacyExportEvidenceKey) {
	t.Helper()
	command, _ := captureOriginalPrivacyCommand(t)
	intent, _ := command.RequestPrivacyExport()
	intent.Proof = identity.PrivacyExportRequestCommand{}.Proof
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	spec := identity.PrivacyExportSnapshotSpecV1{ExportID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: intent.Binding.TenantID,
		SubjectID: intent.Binding.UserID, CommandID: intent.Binding.CommandID, IdentityVersion: intent.ExpectedIdentityVersion,
		PrivacyEpoch: intent.ExpectedPrivacyEpoch + 1, LifecycleSequence: 1, RequestedAtMicroseconds: time.Now().UTC().UnixMicro()}
	for _, projection := range intent.Projections {
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{ContributorID: projection.ContributorID, ProjectionID: projection.ProjectionID, CheckpointPosition: 1})
	}
	snapshot, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := identity.PrivacyExportIntentDigest(intent)
	if err != nil {
		t.Fatal(err)
	}
	result := identity.CommandResult{Binding: intent.Binding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "privacy-request-audit",
		PrivacyExport: &identity.PrivacyExportRequestReceipt{Status: identity.PrivacyExportQueued, Snapshot: snapshot.Record(),
			ExpectedAuthorityVersion: intent.ExpectedAuthorityVersion, ExpectedPrivacyEpoch: intent.ExpectedPrivacyEpoch,
			MaximumBytes: intent.MaximumBytes, ArtifactTTL: intent.ArtifactTTL, IntentDigest: digest}}
	return intent, result, key
}

func TestPrivacyExportRequestRestoresOnlyAuthenticatedOriginalReceipt(t *testing.T) {
	intent, result, key := privacyRequestRestoreFixture(t)
	restored, err := restorePrivacyExportRequestIntent(result, intent.SessionID, intent.SessionVersion, []identity.PrivacyExportEvidenceKey{key})
	if err != nil || !reflect.DeepEqual(restored, intent) {
		t.Fatal("original version vector and exact intent not restored", err)
	}
	for _, changed := range []struct {
		session string
		version uint64
	}{{"another-session", intent.SessionVersion}, {intent.SessionID, intent.SessionVersion + 1}, {"", 0}} {
		if got, err := restorePrivacyExportRequestIntent(result, changed.session, changed.version, []identity.PrivacyExportEvidenceKey{key}); err == nil || got.Binding.CommandID != "" {
			t.Fatal("new session custody replaced original intent", err)
		}
	}
	for _, mutate := range []func(*identity.CommandResult){
		func(r *identity.CommandResult) { r.PrivacyExport.Snapshot.IdentityVersion++ },
		func(r *identity.CommandResult) { r.PrivacyExport.ExpectedPrivacyEpoch++ },
		func(r *identity.CommandResult) { r.PrivacyExport.IntentDigest[0]++ },
		func(r *identity.CommandResult) { r.Outcome = identity.CommitOutcomeUnknown },
	} {
		_, changed, key := privacyRequestRestoreFixture(t)
		mutate(&changed)
		if got, err := restorePrivacyExportRequestIntent(changed, intent.SessionID, intent.SessionVersion, []identity.PrivacyExportEvidenceKey{key}); err == nil || got.Binding.CommandID != "" {
			t.Fatal("unverified receipt produced original intent", err)
		}
	}
	if _, err := restorePrivacyExportRequestIntent(result, intent.SessionID, intent.SessionVersion, nil); err == nil {
		t.Fatal("missing original evidence key admitted")
	}
}
