//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	database "github.com/faustbrian/go-postgres"
)

// TestNativePrivacyExportPartitionedSessionsIntegration retains the existing
// password-origin locale/queue fixture and its historical input/test-owner
// limits. Only ordinary and anonymous session capture are qualified here: the
// native pair must stage actual ordinary data and authenticated empty anonymous
// metadata at one tracked cut. This is not a complete native 23-owner export,
// native signup/session-issuance proof or anonymous export admission.
func TestNativePrivacyExportPartitionedSessionsIntegration(t *testing.T) {
	testPrimaryPasswordCredentialIntegration(t, "identity_test", "", nativePrivacyLocaleJournalProfile)
}

func prepareNativePrivacyPartitionedSessions(t *testing.T, ctx context.Context, pool *database.Pool, config sessionpg.Config, intent identity.PrivacyExportRequestCommand) (*sessionpg.PartitionedSessionPrivacyExportContributor, *sessionpg.PartitionedSessionPrivacyExportContributor) {
	t.Helper()
	if config.Schema != "reauth_sessions" {
		t.Fatal("paired session witness requires the original native fixture schema")
	}
	selected := map[string]int{"identity/session": 0, "identity/anonymous": 0}
	for _, projection := range intent.Projections {
		if _, paired := selected[projection.ContributorID]; paired {
			if projection.ProjectionID != identity.PrivacyExportStagedSubjectV1 {
				t.Fatal("both real session partitions must be selected before proof issuance")
			}
			selected[projection.ContributorID]++
		}
	}
	if selected["identity/session"] != 1 || selected["identity/anonymous"] != 1 {
		t.Fatal("paired session witness requires one exact projection for each semantic owner")
	}
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var total, ordinary, anonymous int
	err := pool.Raw().QueryRow(bounded, `SELECT count(*),
 count(*) FILTER (WHERE session_id=$3 AND record#>'{Authentication,Kind}'='1'::jsonb AND record#>>'{Authentication,Proof,Method}'='password'),
 count(*) FILTER (WHERE record#>'{Authentication,Kind}'='2'::jsonb)
 FROM reauth_sessions.sessions WHERE tenant_id=$1 AND user_id=$2`, string(intent.Binding.TenantID), string(intent.Binding.UserID), intent.SessionID).Scan(&total, &ordinary, &anonymous)
	if err != nil || total != 1 || ordinary != 1 || anonymous != 0 {
		t.Fatal("original subject must retain its eligible password session and no anonymous session", err)
	}
	sessions, guests, err := sessionpg.NewPartitionedSessionPrivacyExportContributors(config)
	if err != nil || sessions == nil || guests == nil || sessions.Descriptor().Owner != "identity/session" || guests.Descriptor().Owner != "identity/anonymous" {
		t.Fatal("compose the actual native paired session owners together", err)
	}
	return sessions, guests
}

// The locale worker already owns this actual lease and has opened/validated
// ordinary bytes against the independently captured original portable oracle.
// Reuse that custody; never claim another worker or read current session rows
// to manufacture an export result after the original session was changed.
func proveNativePrivacyPartitionedSessions(t *testing.T, ctx context.Context, reader *kernel.PrivacyExportWorkerFragmentReader, lease kernel.PrivacyExportWorkerLease, intent identity.PrivacyExportRequestCommand, ordinary identity.PrivacyExportFragmentV1, content []byte) {
	t.Helper()
	record, valid := lease.Record()
	if !valid || reader == nil || record.Job.TenantID != intent.Binding.TenantID || record.Job.UserID != intent.Binding.UserID {
		t.Fatal("paired readback requires the original locale worker's actual retained lease")
	}
	ordinaryBinding, ordinarySelected := record.Snapshot.Contributor("identity/session")
	anonymousBinding, anonymousSelected := record.Snapshot.Contributor("identity/anonymous")
	if !ordinarySelected || !anonymousSelected || ordinaryBinding.ProjectionID != identity.PrivacyExportStagedSubjectV1 ||
		anonymousBinding.ProjectionID != identity.PrivacyExportStagedSubjectV1 || ordinaryBinding.Checkpoint.Position == 0 ||
		ordinaryBinding.Checkpoint != anonymousBinding.Checkpoint || ordinary.Classification != identity.PrivacyExportFragmentData ||
		ordinary.ContributorID != "identity/session" || ordinary.RequestedCheckpoint != ordinaryBinding.Checkpoint ||
		ordinary.ObservedCheckpoint != ordinaryBinding.Checkpoint || ordinary.ContentLength != uint64(len(content)) || ordinary.ContentDigest != sha256.Sum256(content) {
		t.Fatal("ordinary and empty anonymous fragments did not retain the same positive tracked cut")
	}
	var portable []map[string]json.RawMessage
	var id string
	if json.Unmarshal(content, &portable) != nil || len(portable) != 1 || len(portable[0]) != 4 || json.Unmarshal(portable[0]["id"], &id) != nil || id != intent.SessionID {
		t.Fatal("ordinary partition lost or duplicated the original portable session")
	}
	for _, field := range []string{"id", "created_at", "expires_at", "last_seen_at"} {
		if len(portable[0][field]) == 0 {
			t.Fatal("ordinary partition exposed nonportable or credential-bearing fields")
		}
	}
	snapshot := record.Snapshot.Record()
	want := identity.PrivacyExportFragmentV1{
		ExportID: snapshot.ExportID, TenantID: snapshot.TenantID, SubjectID: snapshot.SubjectID,
		CommandID: snapshot.CommandID, PrivacyEpoch: snapshot.PrivacyEpoch,
		EvidenceKeyVersion: snapshot.EvidenceKeyVersion, SnapshotDigest: snapshot.Digest,
		ContributorID: anonymousBinding.ContributorID, ContractMajor: anonymousBinding.ContractMajor, ContractMinor: anonymousBinding.ContractMinor,
		ProjectionID: anonymousBinding.ProjectionID, ScopeKeyDigest: anonymousBinding.ScopeKeyDigest,
		RequestedCheckpoint: anonymousBinding.Checkpoint, ObservedCheckpoint: anonymousBinding.Checkpoint,
		SchemaMajor: 1, Classification: identity.PrivacyExportFragmentNotApplicable,
		ContentLength: 0, ContentDigest: sha256.Sum256(nil),
	}
	var empty bytes.Buffer
	fragment, err := reader.ReadStaged(ctx, lease, "identity/anonymous", 1, &empty)
	if err != nil || fragment != want || empty.Len() != 0 {
		t.Fatal("native encrypted anonymous fragment was not exact empty original-subject metadata", err)
	}
	if err := record.Snapshot.ValidateFragment(fragment, empty.Bytes(), 1); err != nil {
		t.Fatal("empty anonymous retained envelope failed its authenticated original snapshot", err)
	}
}
