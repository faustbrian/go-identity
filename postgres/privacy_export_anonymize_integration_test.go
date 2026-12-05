//go:build integration

package postgres

import (
	"bytes"
	"context"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

func TestAnonymizedExportBatchIntegration(t *testing.T) {
	for _, held := range []bool{false, true} {
		name := "unheld archive remains pending erasure"
		if held {
			name = "held archive remains retained"
		}
		t.Run(name, func(t *testing.T) {
			runPrivacyAllocationIntegration(t, func(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, seal PrivacyExportWorkerObjectSeal, manifest identity.PrivacyExportSealedManifestRecordV1) {
				proveAnonymizedExportBatch(t, ctx, pool, store, lease, seal, manifest, held)
			})
		})
	}
	t.Run("all older object generations retain independent custody", func(t *testing.T) {
		runPrivacyAllocationIntegration(t, proveAnonymizedExportMultipleGenerations)
	})
}

func proveAnonymizedExportBatch(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, seal PrivacyExportWorkerObjectSeal, manifest identity.PrivacyExportSealedManifestRecordV1, held bool) {
	t.Helper()
	sealed, valid := seal.Record()
	leased, hasLease := lease.Record()
	if !valid || !hasLease || sealed.Reservation.Job != leased.Job || sealed.ManifestDigest != manifest.Digest {
		t.Fatal("anonymization cleanup requires the original native receipt, lease and authenticated seal")
	}
	key := leased.Job
	historicalEpoch := leased.Snapshot.Record().PrivacyEpoch
	pendingEpoch := historicalEpoch + 1
	readCustody := func() [2]string {
		t.Helper()
		var found [2]string
		if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(j)::text,to_jsonb(o)::text
FROM identity.privacy_export_jobs j JOIN identity.privacy_export_objects o USING(tenant_id,user_id,export_id)
WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.export_id=$3 AND o.worker_generation=$4::numeric`,
			string(key.TenantID), string(key.UserID), string(key.ExportID), strconv.FormatUint(leased.Generation, 10)).Scan(&found[0], &found[1]); err != nil {
			t.Fatal("read original retained export custody", err)
		}
		return found
	}
	original := readCustody()
	var originalManifest []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT manifest_record FROM identity.privacy_export_objects
WHERE export_id=$1 AND worker_generation=$2::numeric`, string(key.ExportID), strconv.FormatUint(leased.Generation, 10)).Scan(&originalManifest); err != nil {
		t.Fatal("retain the original authenticated manifest bytes", err)
	}
	pending := admitAnonymizeForExportFixture(t, ctx, pool, key)
	if pending.PreviousPrivacyEpoch != historicalEpoch || pending.PrivacyEpoch != pendingEpoch ||
		pending.Generation != 1 || pending.Status != identity.RevocationPending || pending.LegalHold {
		t.Fatal("fixture did not retain the native next-epoch pending generation")
	}
	currentEpoch, currentHoldVersion := pending.PrivacyEpoch, pending.LegalHoldVersion
	if held {
		tag, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+1
WHERE tenant_id=$1 AND user_id=$2 AND privacy_disposition='anonymization-pending' AND status='suspended'
AND version=$3::text::numeric AND authority_version=$4::text::numeric AND privacy_epoch=$5::text::numeric
AND NOT legal_hold AND legal_hold_version=$6::text::numeric`, string(key.TenantID), string(key.UserID),
			strconv.FormatUint(pending.UserVersion, 10), strconv.FormatUint(pending.AuthorityVersion, 10),
			strconv.FormatUint(pending.PrivacyEpoch, 10), strconv.FormatUint(pending.LegalHoldVersion, 10))
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatal("place a new current hold after the unheld pending admission", err)
		}
		currentEpoch++
		currentHoldVersion++
	}
	scope := UserAnonymizeExportScope{TenantID: key.TenantID, UserID: key.UserID, CascadeID: pending.CascadeID, Generation: pending.Generation}
	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign cleanup scope entropy", err)
	}
	for _, variant := range []struct {
		name string
		edit func(*UserAnonymizeExportScope)
	}{
		{"generation", func(s *UserAnonymizeExportScope) { s.Generation++ }},
		{"cascade", func(s *UserAnonymizeExportScope) { s.CascadeID = identity.CascadeID(other) }},
		{"tenant", func(s *UserAnonymizeExportScope) { s.TenantID = identity.TenantID(other) }},
		{"subject", func(s *UserAnonymizeExportScope) { s.UserID = identity.UserID(other) }},
	} {
		t.Run("wrong "+variant.name+" returns no cleanup metadata", func(t *testing.T) {
			selected := scope
			variant.edit(&selected)
			got, err := store.ScheduleAnonymizedExportBatch(ctx, selected, 0, 1)
			if err == nil || len(got.Jobs) != 0 || got.More || readCustody() != original {
				t.Fatal("wrong native generation or subject disclosed jobs or changed original custody", err)
			}
		})
	}
	for _, current := range []struct {
		name, column, changed, restored string
	}{
		{"privacy epoch", "privacy_epoch", strconv.FormatUint(currentEpoch+1, 10), strconv.FormatUint(currentEpoch, 10)},
		{"privacy disposition", "privacy_disposition", "idle", "anonymization-pending"},
	} {
		t.Run("changed current "+current.name+" cannot schedule historical cleanup", func(t *testing.T) {
			statement := `UPDATE identity.users SET ` + current.column + `=$3 WHERE tenant_id=$1 AND user_id=$2`
			if _, err := pool.Raw().Exec(ctx, statement, string(key.TenantID), string(key.UserID), current.changed); err != nil {
				t.Fatal("change only the disposable current subject fence", err)
			}
			t.Cleanup(func() {
				cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if _, err := pool.Raw().Exec(cleanup, statement, string(key.TenantID), string(key.UserID), current.restored); err != nil {
					t.Error("restore disposable current subject fence", err)
				}
			})
			got, err := store.ScheduleAnonymizedExportBatch(ctx, scope, 0, 1)
			if err == nil || len(got.Jobs) != 0 || got.More || readCustody() != original {
				t.Fatal("stale pending admission scheduled cleanup against a changed current subject", err)
			}
		})
	}
	for _, cursor := range []uint64{historicalEpoch, pendingEpoch, currentEpoch} {
		got, err := store.ScheduleAnonymizedExportBatch(ctx, scope, cursor, 1)
		if err != nil || len(got.Jobs) != 0 || got.More || readCustody() != original {
			t.Fatal("exclusive cursor selected an earlier export or changed its custody", cursor, err)
		}
	}
	if got, err := store.ReadAnonymizedExportErasures(ctx, scope, key.ExportID); err == nil || len(got) != 0 {
		t.Fatal("an unscheduled live archive returned anonymization erasure custody", err)
	}
	batch, err := store.ScheduleAnonymizedExportBatch(ctx, scope, 0, 1)
	if err != nil || len(batch.Jobs) != 1 || batch.More {
		t.Fatal("bounded batch did not return exactly the retained older-epoch export", err)
	}
	job := batch.Jobs[0]
	wantErasure := identity.PrivacyExportErasurePending
	if held {
		wantErasure = identity.PrivacyExportErasureRetainedUnderHold
	}
	cleanup := job.Cleanup
	if job.ExportID != key.ExportID || job.PrivacyEpoch != historicalEpoch || job.PrivacyEpoch >= pendingEpoch || cleanup.Validate() != nil ||
		cleanup.Status != identity.PrivacyExportCancelled || cleanup.ErasureStatus != wantErasure || cleanup.ErasureOperation == nil ||
		cleanup.ErasureOperation.Generation != 1 || cleanup.ErasureOperation.ReconciliationRequired == held {
		t.Fatal("cleanup lost its original epoch, durable denial, operation or nonterminal hold outcome")
	}
	var status, operation, reason, holdVersion string
	var retainedManifest, retainedDigest []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT status,erasure_operation_id,erasure_reason,erasure_legal_hold_version::text,manifest_record,manifest_digest
FROM identity.privacy_export_objects WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND worker_generation=$4::numeric`,
		string(key.TenantID), string(key.UserID), string(key.ExportID), strconv.FormatUint(leased.Generation, 10)).Scan(
		&status, &operation, &reason, &holdVersion, &retainedManifest, &retainedDigest); err != nil {
		t.Fatal("read scheduled original object and hold custody", err)
	}
	wantReason := "job-terminated"
	if held {
		wantReason = "legal-hold"
	}
	if status != string(wantErasure) || operation != string(cleanup.ErasureOperation.OperationID) || reason != wantReason ||
		holdVersion != strconv.FormatUint(currentHoldVersion, 10) || !bytes.Equal(retainedManifest, originalManifest) || !bytes.Equal(retainedDigest, manifest.Digest[:]) {
		t.Fatal("cleanup substituted authenticated archive custody or the original current hold")
	}
	scheduled := readCustody()
	proveAnonymizedExportErasureDiscovery(t, ctx, pool, store, scope, key, leased.Generation, held)
	for range 3 {
		repeated, err := store.ScheduleAnonymizedExportBatch(ctx, scope, 0, 1)
		if err != nil || !reflect.DeepEqual(repeated, batch) || readCustody() != scheduled {
			t.Fatal("same-cursor retry changed the job, erasure operation, deadline, hold or archive", err)
		}
	}
	var disposition, cascadeState string
	var retainedEpoch, retainedHoldVersion, admittedHoldVersion string
	var currentHeld, admittedHeld bool
	var attempts int
	if err := pool.Raw().QueryRow(ctx, `SELECT u.privacy_disposition,u.privacy_epoch::text,u.legal_hold,u.legal_hold_version::text,
c.state,c.legal_hold,c.legal_hold_version::text,
(SELECT count(*) FROM identity.privacy_export_erasure_attempts a WHERE a.export_id=$4)
FROM identity.users u JOIN identity.user_anonymize_cascades c USING(tenant_id,user_id)
WHERE u.tenant_id=$1 AND u.user_id=$2 AND c.cascade_id=$3 AND c.generation=1`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), string(key.ExportID)).Scan(&disposition, &retainedEpoch,
		&currentHeld, &retainedHoldVersion, &cascadeState, &admittedHeld, &admittedHoldVersion, &attempts); err != nil ||
		disposition != "anonymization-pending" || retainedEpoch != strconv.FormatUint(currentEpoch, 10) || currentHeld != held ||
		retainedHoldVersion != strconv.FormatUint(currentHoldVersion, 10) || admittedHeld ||
		admittedHoldVersion != strconv.FormatUint(pending.LegalHoldVersion, 10) || cascadeState != "pending" || attempts != 0 {
		t.Fatal("cleanup scheduling claimed terminal anonymization or performed a storage erasure attempt", err)
	}
}

// Only the pending SQL phase is committed here. Public authorization, proof,
// external fences and outbox admission remain covered by their own native tests.
func admitAnonymizeForExportFixture(t *testing.T, ctx context.Context, pool *database.Pool, key PrivacyExportWorkerJobKey) identity.UserAnonymizeReceipt {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal("begin fixture-only pending admission", err)
	}
	defer tx.Rollback(ctx)
	for _, statement := range []string{userAnonymizeFenceSQL, userAnonymizeFenceValidateSQL, userAnonymizeCascadeSQL} {
		if _, err := tx.Exec(ctx, statement); err != nil {
			t.Fatal("install native pending schema in the isolated export fixture", err)
		}
	}
	spec := anonymizationProofIntent()
	spec.Binding.TenantID, spec.Binding.UserID = key.TenantID, key.UserID
	spec.Binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal("pending admission command entropy", err)
	}
	var userVersion, authorityVersion, epoch, holdVersion string
	if err := tx.QueryRow(ctx, `SELECT version::text,authority_version::text,privacy_epoch::text,legal_hold_version::text
FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, string(key.TenantID), string(key.UserID)).Scan(
		&userVersion, &authorityVersion, &epoch, &holdVersion); err != nil {
		t.Fatal("read native current subject admission versions", err)
	}
	for _, field := range []struct {
		value string
		out   *uint64
	}{{userVersion, &spec.ExpectedUserVersion}, {authorityVersion, &spec.ExpectedAuthorityVersion}, {epoch, &spec.ExpectedPrivacyEpoch}, {holdVersion, &spec.ExpectedLegalHoldVersion}} {
		*field.out, err = strconv.ParseUint(field.value, 10, 64)
		if err != nil {
			t.Fatal("parse retained native subject version", err)
		}
	}
	contracts := testUserAnonymizeContracts()
	snapshot, err := freezeUserAnonymizeConsumers(contracts)
	if err != nil {
		t.Fatal(err)
	}
	spec.ConsumerManifestSHA256, err = UserAnonymizeConsumerManifestDigest(contracts)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewUserAnonymizeCommand(spec)
	if err != nil {
		t.Fatal(err)
	}
	seedPendingAnonymizeCommand(t, ctx, tx, spec.Binding)
	w := pendingAnonymizeFixtureWork(ctx, tx, command, spec)
	pending, err := admitUserAnonymizePending(ctx, w, snapshot, time.Hour)
	if err != nil {
		t.Fatal("admit native pending generation beside the retained historical archive", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("commit fixture-only pending SQL", err)
	}
	return pending
}
