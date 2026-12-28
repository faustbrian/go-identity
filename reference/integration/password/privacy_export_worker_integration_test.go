//go:build integration

package passwordintegration_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

const (
	nativePrivacyWorkerRaceProfile    = "privacy-export-worker"
	nativePrivacyWorkerLostAckProfile = "privacy-export-worker-lost-ack"
	nativePrivacyLocaleJournalProfile = "privacy-export-locale-journal"
)

func nativePrivacyWorkerProfile(profile string) bool {
	return profile == nativePrivacyWorkerRaceProfile || profile == nativePrivacyWorkerLostAckProfile || profile == nativePrivacyDownloadIssueProfile ||
		profile == nativePrivacyLocaleJournalProfile || profile == nativePrivacyLocalSealProfile || profile == nativePrivacyTOTPCaptureProfile
}

func TestNativePrivacyExportWorkerLeaseIntegration(t *testing.T) {
	testIsolatedPrimaryPasswordCredentialIntegration(t, "", nativePrivacyWorkerRaceProfile)
}

func TestNativePrivacyExportWorkerLeaseLostAckIntegration(t *testing.T) {
	testIsolatedPrimaryPasswordCredentialIntegration(t, "", nativePrivacyWorkerLostAckProfile)
}

func nativePrivacyWorkerStore(t *testing.T, pool *database.Pool, key identity.PrivacyExportEvidenceKey) *kernel.PrivacyExportWorkerStore {
	t.Helper()
	store, err := kernel.NewPrivacyExportWorkerStore(pool, kernel.PrivacyExportWorkerStoreConfig{
		MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second, JobDuration: time.Minute,
		EvidenceKeys: []identity.PrivacyExportEvidenceKey{key},
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func proveNativePrivacyWorkerLease(t *testing.T, ctx context.Context, pool *database.Pool, key identity.PrivacyExportEvidenceKey, intent identity.PrivacyExportRequestCommand, jobID identity.PrivacyExportJobID) {
	t.Helper()
	store := nativePrivacyWorkerStore(t, pool, key)
	job := kernel.PrivacyExportWorkerJobKey{TenantID: intent.Binding.TenantID, UserID: intent.Binding.UserID, ExportID: jobID}
	claim := func() kernel.PrivacyExportWorkerClaimID {
		t.Helper()
		id, err := kernel.NewPrivacyExportWorkerClaimID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	ids := [2]kernel.PrivacyExportWorkerClaimID{claim(), claim()}
	var group sync.WaitGroup
	var results [2]kernel.PrivacyExportWorkerLease
	var failures [2]error
	for i, id := range ids {
		group.Go(func() {
			results[i], failures[i] = store.Claim(ctx, job, id)
		})
	}
	group.Wait()
	if (failures[0] == nil) == (failures[1] == nil) {
		t.Fatal("competing claims did not produce exactly one worker", failures)
	}
	winner := 0
	if failures[0] != nil {
		winner = 1
	}
	original, ok := results[winner].Record()
	if !ok || original.Job != job || original.ClaimID != ids[winner] || original.Generation != 1 ||
		original.Snapshot.Record().ExportID != jobID || original.Snapshot.Record().CommandID != intent.Binding.CommandID ||
		!original.LeaseUntil.Before(original.Deadline) {
		t.Fatal("winner did not restore the current retained job and its original lease")
	}
	retry, err := store.Claim(ctx, job, ids[winner])
	retried, ok := retry.Record()
	if err != nil || !ok || retried.Generation != original.Generation || !retried.LeaseUntil.Equal(original.LeaseUntil) || !retried.Deadline.Equal(original.Deadline) {
		t.Fatal("exact claim recovery renewed work or changed its generation", err)
	}
	heartbeat, err := store.Heartbeat(ctx, retry)
	renewed, ok := heartbeat.Record()
	if err != nil || !ok || renewed.ClaimID != original.ClaimID || renewed.Generation != original.Generation ||
		!renewed.LeaseUntil.After(original.LeaseUntil) || !renewed.Deadline.Equal(original.Deadline) {
		t.Fatal("heartbeat changed claim identity or its hard deadline", err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=requested_at+interval '1 microsecond'
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(job.TenantID), string(job.UserID), string(job.ExportID)); err != nil {
		t.Fatal("expire fixture custody", err)
	}
	if retry, err := store.Claim(ctx, job, ids[winner]); err == nil {
		_, live := retry.Record()
		t.Fatal("expired custody resumed without reconciliation", live)
	}
	if _, err := store.Claim(ctx, job, ids[1-winner]); err == nil {
		t.Fatal("another worker took over an expired running job without reconciliation")
	}
	if _, err := store.Heartbeat(ctx, heartbeat); err == nil {
		t.Fatal("an expired worker renewed its old generation")
	}
}

func proveNativePrivacyWorkerLeaseLostAck(t *testing.T, ctx context.Context, pool *database.Pool, key identity.PrivacyExportEvidenceKey, intent identity.PrivacyExportRequestCommand, jobID identity.PrivacyExportJobID) {
	t.Helper()
	fault := &reauthenticationCommitFault{marker: []byte("UPDATE identity.privacy_export_jobs SET status='running'")}
	faultPool, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 2, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.DialFunc = fault.dial
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, faultPool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := faultPool.Close(cleanup); err != nil {
			t.Error("could not close acknowledgement fault pool")
		}
	})
	job := kernel.PrivacyExportWorkerJobKey{TenantID: intent.Binding.TenantID, UserID: intent.Binding.UserID, ExportID: jobID}
	claim, err := kernel.NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal(err)
	}
	lost, err := nativePrivacyWorkerStore(t, faultPool, key).Claim(ctx, job, claim)
	if _, ok := lost.Record(); !fault.hit.Load() || !errors.Is(err, kernel.ErrPrivacyExportWorkerOutcomeUnknown) || ok {
		t.Fatal("an unacknowledged claim disclosed or classified lease authority", err)
	}
	var storedExpiry, storedDeadline time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT worker_lease_until,worker_deadline FROM identity.privacy_export_jobs
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND status='running' AND worker_generation=1 AND worker_claim_id=$4`, string(job.TenantID), string(job.UserID), string(job.ExportID), string(claim)).Scan(&storedExpiry, &storedDeadline); err != nil {
		t.Fatal("original durable claim was not committed", err)
	}
	recovery, err := nativePrivacyWorkerStore(t, pool, key).Claim(ctx, job, claim)
	record, ok := recovery.Record()
	if err != nil || !ok || record.ClaimID != claim || record.Generation != 1 || !record.LeaseUntil.Equal(storedExpiry) || !record.Deadline.Equal(storedDeadline) {
		t.Fatal("recovery altered the original committed lease", err)
	}
}
