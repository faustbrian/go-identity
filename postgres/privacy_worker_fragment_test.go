package postgres

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func workerFragmentLeaseFixture(t *testing.T, epoch uint64) PrivacyExportWorkerLeaseRecord {
	t.Helper()
	key, err := identity.NewPrivacyExportEvidenceKey(7, [32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	const id = "AQEBAQEBAQEBAQEBAQEBAQ"
	spec := identity.PrivacyExportSnapshotSpecV1{
		ExportID: id, TenantID: id, SubjectID: id, CommandID: id,
		IdentityVersion: 1, PrivacyEpoch: epoch, LifecycleSequence: 3,
		RequestedAtMicroseconds: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC).UnixMicro(),
	}
	for _, owner := range identity.PrivacyExportContributorsV1() {
		projection := identity.PrivacyExportSubjectJournalV1
		if owner == "identity/email" {
			projection = identity.PrivacyExportStagedSubjectV1
		}
		spec.Cuts = append(spec.Cuts, identity.PrivacyExportContributorCutV1{
			ContributorID: owner, ProjectionID: projection, CheckpointPosition: 1,
		})
	}
	snapshot, err := key.SealSnapshotV1(spec)
	if err != nil {
		t.Fatal(err)
	}
	requested := time.UnixMicro(spec.RequestedAtMicroseconds).UTC()
	return PrivacyExportWorkerLeaseRecord{
		Job:     PrivacyExportWorkerJobKey{TenantID: id, UserID: id, ExportID: id},
		ClaimID: id, Generation: 1, LeaseUntil: requested.Add(30 * time.Second),
		Deadline: requested.Add(2 * time.Minute), Snapshot: snapshot,
		MaximumBytes: 100, ArtifactTTL: time.Hour,
	}
}

func TestPrivacyWorkerFragmentRequiresConfiguredCurrentLease(t *testing.T) {
	var store *PrivacyExportWorkerStore
	fragment, err := store.readStagedFragment(t.Context(), PrivacyExportWorkerLease{}, "identity/email", fragmentCipherFixture(t), 1, io.Discard)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || fragment != (identity.PrivacyExportFragmentV1{}) {
		t.Fatal("unconfigured worker released fragment metadata", err)
	}
}

func TestPrivacyWorkerFragmentRequiresExactRetainedLeaseAndStagedOwner(t *testing.T) {
	original := workerFragmentLeaseFixture(t, 2)
	stored := privacyWorkerJob{status: identity.PrivacyExportRunning, record: original}
	for name, change := range map[string]func(*privacyWorkerJob, *PrivacyExportWorkerLeaseRecord){
		"claim": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) {
			supplied.ClaimID = "AgICAgICAgICAgICAgICAg"
		},
		"generation":      func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) { supplied.Generation++ },
		"zero generation": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) { supplied.Generation = 0 },
		"lease extension": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) {
			supplied.LeaseUntil = supplied.LeaseUntil.Add(time.Second)
		},
		"hard deadline": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) {
			supplied.Deadline = supplied.Deadline.Add(time.Second)
		},
		"tenant": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) {
			supplied.Job.TenantID = "AgICAgICAgICAgICAgICAg"
		},
		"subject": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) {
			supplied.Job.UserID = "AgICAgICAgICAgICAgICAg"
		},
		"job": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) {
			supplied.Job.ExportID = "AgICAgICAgICAgICAgICAg"
		},
		"missing snapshot": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) {
			supplied.Snapshot = identity.PrivacyExportSnapshotV1{}
		},
		"different snapshot epoch": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) {
			supplied.Snapshot = workerFragmentLeaseFixture(t, 3).Snapshot
		},
		"admission budget": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) { supplied.MaximumBytes++ },
		"artifact ttl": func(_ *privacyWorkerJob, supplied *PrivacyExportWorkerLeaseRecord) {
			supplied.ArtifactTTL += time.Second
		},
		"queued": func(current *privacyWorkerJob, _ *PrivacyExportWorkerLeaseRecord) {
			current.status = identity.PrivacyExportQueued
		},
		"cancelled": func(current *privacyWorkerJob, _ *PrivacyExportWorkerLeaseRecord) {
			current.status = identity.PrivacyExportCancelled
		},
	} {
		t.Run(name, func(t *testing.T) {
			current, supplied := stored, original
			change(&current, &supplied)
			if limit, err := privacyWorkerFragmentLimit(current, supplied, "identity/email", identity.PrivacyExportStagedSubjectV1, 80); err == nil || limit != 0 {
				t.Fatal("noncurrent lease admitted staged bytes", err)
			}
		})
	}
	for _, owner := range []string{"identity/password", "unknown", ""} {
		if limit, err := privacyWorkerFragmentLimit(stored, original, owner, identity.PrivacyExportStagedSubjectV1, 80); err == nil || limit != 0 {
			t.Fatal("non-staged contributor admitted", err)
		}
	}
	for _, maximum := range []uint64{0, 1<<30 + 1} {
		if limit, err := privacyWorkerFragmentLimit(stored, original, "identity/email", identity.PrivacyExportStagedSubjectV1, maximum); err == nil || limit != 0 {
			t.Fatal("invalid caller budget admitted", err)
		}
	}
	for _, maximum := range []uint64{1, 80, 100, 101, 1 << 30} {
		limit, err := privacyWorkerFragmentLimit(stored, original, "identity/email", identity.PrivacyExportStagedSubjectV1, maximum)
		if err != nil || limit != min(maximum, original.MaximumBytes) {
			t.Fatal("caller or retained admission limit was enlarged", err)
		}
	}
}

func TestPrivacyWorkerFragmentDeadlineAccountsForPrimaryReadLatency(t *testing.T) {
	record := workerFragmentLeaseFixture(t, 2)
	primaryNow := record.LeaseUntil.Add(-10 * time.Second)
	// This local start deliberately predates the test call: using time.Now
	// after a primary query would grant its latency back to the worker.
	started := time.Now().Add(-3 * time.Second)
	deadline, err := privacyWorkerFragmentReadDeadline(record, primaryNow, started)
	if err != nil || !deadline.Equal(started.Add(10*time.Second)) {
		t.Fatal("primary read latency extended worker authority", err)
	}
	record.Deadline = primaryNow.Add(2 * time.Second)
	record.LeaseUntil = record.Deadline
	deadline, err = privacyWorkerFragmentReadDeadline(record, primaryNow, started)
	if err != nil || !deadline.Equal(started.Add(2*time.Second)) {
		t.Fatal("hard deadline did not shorten the lease", err)
	}
	ctx, cancel := context.WithDeadline(t.Context(), deadline)
	defer cancel()
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatal("latency already consumed authority but reading remains permitted")
	}
	for _, now := range []time.Time{record.Deadline, record.Deadline.Add(time.Microsecond), record.LeaseUntil, time.UnixMicro(record.Snapshot.Record().RequestedAtMicroseconds - 1)} {
		if _, err := privacyWorkerFragmentReadDeadline(record, now, started); err == nil {
			t.Fatal("exclusive expiry or pre-admission primary time admitted")
		}
	}
}

// Uninitialized or deserialized handles must not select authority, run a
// query, or copy any bytes into a processor's sink.
func TestPrivacyJournalWorkZeroDeniesEveryEffect(t *testing.T) {
	var zero PrivacyExportJournalWork
	if snapshot, maximum, err := zero.Scope(nil); err == nil || snapshot.Valid() || maximum != 0 {
		t.Fatal("zero journal work selected a scope")
	}
	if rows, err := zero.Query(t.Context(), nil, "SELECT 1"); err == nil || rows != nil {
		t.Fatal("zero journal work opened a query")
	}
	if err := zero.Stage(t.Context(), nil, []byte("fixture")); err == nil {
		t.Fatal("zero journal work accepted content")
	}
}
