//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
)

// Ordinary integration runs must not wait for the real minimum archive TTL.
func TestReferencePostgresInitialExpiredArchiveErasure(t *testing.T) {
	if os.Getenv("IDENTITY_REFERENCE_REAL_EXPIRY_WITNESS") != "1" {
		t.Skip("set IDENTITY_REFERENCE_REAL_EXPIRY_WITNESS=1 for the bounded real-expiry witness")
	}
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("local archive erasure requires the supported filesystem fence")
	}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true,
		privacyArchiveHolds: true, privacyArchiveErasure: true, privacyArchiveInitialExpiry: true,
	}, true)
}

func proveReferenceInitialExpiredArchiveErasure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	erasure, err := features.PrivacyArchiveErasure()
	if err != nil || erasure == nil || c.PrivacyArchiveHoldAdministration == nil || !c.PrivacyArchiveHoldAdministration.EnableErasure {
		t.Fatal("explicitly selected local archive erasure owner unavailable", err)
	}
	var consumer identity.ExportErasureConsumer = erasure
	transport := *client
	transport.Jar = nil
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "initial-expiry-archive-target")
	artifact := prepareReferenceLocalErasureArchiveWithTTL(t, ctx, f, features, c, target, 15*time.Minute)
	sealed, valid := artifact.Seal.Record()
	leased, hasLease := artifact.Lease.Record()
	manifest := artifact.Manifest
	if !valid || !hasLease || artifact.Job.TenantID != otpTenant || artifact.Job.UserID != target.user || artifact.Generation != 1 ||
		sealed.Reservation.Job != artifact.Job || sealed.Reservation.Generation != artifact.Generation || sealed.Reservation.ObjectID != artifact.ObjectID ||
		manifest.Digest != sealed.ManifestDigest || manifest.ExpiresAtMicroseconds-manifest.CreatedAtMicroseconds != (15*time.Minute).Microseconds() {
		t.Fatal("real expiry requires the original subject's authenticated minimum-TTL sealed archive")
	}
	root := c.PrivacyArchiveHoldAdministration.ArchiveRoot
	assertPrivateBytes := func(name string, expected []byte) {
		t.Helper()
		body, readErr := root.ReadFile(name)
		info, statErr := root.Stat(name)
		defer clear(body)
		if readErr != nil || statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || !bytes.Equal(body, expected) {
			t.Fatal("private archive content changed or lost its restricted custody", readErr, statErr)
		}
	}
	holdDigest := sha256.Sum256([]byte("identity-archive-erasure-hold-v1\x00" + string(artifact.Job.TenantID) + "\x00" + string(target.user)))
	holdState := "hold-v1-" + hex.EncodeToString(holdDigest[:]) + ".state"
	assertNoHoldState := func() {
		t.Helper()
		if _, err := root.Lstat(holdState); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("never-held target unexpectedly has local hold state", err)
		}
	}
	type subjectState struct {
		held           bool
		version, epoch uint64
	}
	readSubject := func() subjectState {
		t.Helper()
		var found subjectState
		if err := f.pool.Raw().QueryRow(ctx, `SELECT legal_hold,legal_hold_version,privacy_epoch
FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(target.user)).Scan(&found.held, &found.version, &found.epoch); err != nil {
			t.Fatal("read exact archive subject hold and privacy epoch", err)
		}
		return found
	}
	readPrimary := func() [2]string {
		t.Helper()
		var found [2]string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT to_jsonb(o)::text,
 (SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.operation_id)::text,'[]')
  FROM identity.privacy_export_erasure_attempts a WHERE a.export_id=o.export_id AND a.object_generation=o.worker_generation)
FROM identity.privacy_export_objects o WHERE o.export_id=$1 AND o.worker_generation=$2::numeric
 AND o.tenant_id=$3 AND o.user_id=$4 AND o.object_id=$5`, string(artifact.Job.ExportID), strconv.FormatUint(artifact.Generation, 10),
			string(artifact.Job.TenantID), string(artifact.Job.UserID), string(artifact.ObjectID)).Scan(&found[0], &found[1]); err != nil {
			t.Fatal("read exact retained object and durable erasure attempts", err)
		}
		return found
	}
	initial := readSubject()
	if initial.held || initial.version != 1 || initial.epoch != leased.Snapshot.Record().PrivacyEpoch {
		t.Fatal("real published archive did not begin at its original never-held version and privacy epoch")
	}
	assertNoHoldState()
	assertPrivateBytes(artifact.Filename, artifact.Ciphertext)
	ready, err := artifact.Store.ReadPrivacyExportStatus(ctx, artifact.Job)
	if err != nil || ready.Validate() != nil || ready.Status != identity.PrivacyExportReady || ready.ObjectState != "published" || ready.Version != artifact.Generation {
		t.Fatal("real expiry witness did not start with the published original archive", err)
	}
	beforeExpiry := readPrimary()
	if beforeExpiry[1] != "[]" {
		t.Fatal("initial publication fabricated a physical erasure attempt")
	}
	publication, err := artifact.Store.PublishObject(ctx, artifact.Lease, artifact.Seal)
	published, valid := publication.Record()
	expiresAt := time.UnixMicro(manifest.ExpiresAtMicroseconds).UTC()
	if err != nil || !valid || published.State != "published" || !published.PublishedAt.Before(expiresAt) || published.ErasureOperationID != "" || published.ErasureGeneration != 0 || readPrimary() != beforeExpiry {
		t.Fatal("original lease and committed seal did not recover unchanged publication before expiry", err)
	}
	assertNoHoldState()
	assertPrivateBytes(artifact.Filename, artifact.Ciphertext)

	sentinelID, err := identity.NewCommandID()
	if err != nil || string(sentinelID) == string(artifact.ObjectID) {
		t.Fatal("independent neighboring object identity unavailable", err)
	}
	sentinelName := "object-" + string(sentinelID)
	sentinelBytes := []byte("independent-private-object-must-survive-initial-expiry")
	sentinel, err := root.OpenFile(sentinelName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal("create unrelated private content", err)
	}
	n, writeErr := sentinel.Write(sentinelBytes)
	syncErr := sentinel.Sync()
	closeErr := sentinel.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || n != len(sentinelBytes) {
		t.Fatal("persist unrelated private content")
	}
	waitReferenceArchivePrimaryExpiry(t, ctx, f, expiresAt)
	assertPrivateBytes(artifact.Filename, artifact.Ciphertext)
	assertNoHoldState()
	expired, err := artifact.Store.PublishObject(ctx, artifact.Lease, artifact.Seal)
	denied, valid := expired.Record()
	if err != nil || !valid || denied.State != "erasure-pending" || denied.ErasureGeneration != 1 || denied.ErasureOperationID == "" || !denied.PublishedAt.Equal(published.PublishedAt) {
		t.Fatal("original publication replay did not durably schedule its actual expiry", err)
	}
	request, pending, err := artifact.Store.ReadScheduledExportErasure(ctx, artifact.Job, artifact.Generation)
	wantPending := identity.ExportErasureResult{OperationID: denied.ErasureOperationID, Generation: 1, State: identity.ExportErasurePending}
	if err != nil || request.Validate() != nil || pending != wantPending || request.Version != 1 || request.Generation != 1 ||
		request.TenantID != artifact.Job.TenantID || request.SubjectID != target.user || request.ExportID != artifact.Job.ExportID ||
		request.ObjectGeneration != artifact.Generation || request.LegalHoldVersion != 1 || request.PrivacyEpoch != initial.epoch ||
		request.ManifestDigest != manifest.Digest || request.SnapshotDigest != manifest.SnapshotDigest ||
		request.ObjectReferenceDigest != sealed.Reservation.ObjectReferenceDigest || request.ReservationClaimID != identity.CommandID(leased.ClaimID) ||
		!request.ReservedAt.Equal(sealed.Reservation.ReservedAt) || request.Custody != identity.ExportErasureSealedArchive || request.Reason != identity.ExportErasureLifetimeExpired {
		t.Fatal("pending expiry lost the exact original unheld sealed archive custody", err)
	}
	pendingPrimary := readPrimary()
	if pendingPrimary[1] != "[]" {
		t.Fatal("expiry scheduling fabricated an erasure attempt")
	}
	if result, err := consumer.ApplyExportErasure(ctx, request); err != nil || result != wantPending || readPrimary() != pendingPrimary {
		t.Fatal("unprepared initial expiry armed an attempt or lost the durable pending result", err)
	}
	assertNoHoldState()
	assertPrivateBytes(artifact.Filename, artifact.Ciphertext)
	assertPrivateBytes(sentinelName, sentinelBytes)
	if err := erasure.PrepareInitialExpiredArchiveErasure(ctx, request); err != nil {
		t.Fatal("exact genuine initial expiry did not initialize its original local fence", err)
	}
	var initialFence [9]byte
	binary.BigEndian.PutUint64(initialFence[:8], 1)
	assertPrivateBytes(holdState, initialFence[:])
	if readPrimary() != pendingPrimary || readSubject() != initial {
		t.Fatal("initial fence preparation changed primary custody, attempts, or subject authority")
	}
	assertPrivateBytes(artifact.Filename, artifact.Ciphertext)
	done := identity.ExportErasureResult{OperationID: request.OperationID, Generation: request.Generation, State: identity.ExportErasureErased}
	if result, err := consumer.ApplyExportErasure(ctx, request); err != nil || result != done {
		t.Fatal("prepared original expiry did not erase its real ciphertext durably", err)
	}
	for _, name := range []string{artifact.Filename, "stage-" + string(artifact.ObjectID)} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("erased archive retained original ciphertext or staging bytes", err)
		}
	}
	assertPrivateBytes("archive-write-v1-"+string(artifact.ObjectID), []byte{1})
	assertPrivateBytes(sentinelName, sentinelBytes)
	var attempts, exactAttempts int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE operation_id=$1 AND erasure_generation=$4::numeric
 AND legal_hold_version=1 AND manifest_digest=$5 AND object_ref_digest=$6 AND snapshot_digest=$7
 AND privacy_epoch=$8::numeric AND reservation_claim_id=$9 AND reserved_at=$10
 AND started_at>=reserved_at AND observed_at>=started_at AND evidence='delete-acknowledged')
FROM identity.privacy_export_erasure_attempts WHERE export_id=$2 AND object_generation=$3::numeric`,
		string(request.OperationID), string(artifact.Job.ExportID), strconv.FormatUint(artifact.Generation, 10), strconv.FormatUint(request.Generation, 10),
		request.ManifestDigest[:], request.ObjectReferenceDigest[:], request.SnapshotDigest[:], strconv.FormatUint(request.PrivacyEpoch, 10),
		string(request.ReservationClaimID), request.ReservedAt).Scan(&attempts, &exactAttempts); err != nil || attempts != 1 || exactAttempts != 1 {
		t.Fatal("physical deletion lacks one exact durable acknowledged attempt", err)
	}
	type privateEntry struct {
		mode    os.FileMode
		size    int64
		changed time.Time
		digest  [32]byte
	}
	readFiles := func() map[string]privateEntry {
		t.Helper()
		entries, err := fs.ReadDir(root.FS(), ".")
		if err != nil {
			t.Fatal("read retained private archive inventory", err)
		}
		found := make(map[string]privateEntry, len(entries))
		for _, entry := range entries {
			body, readErr := root.ReadFile(entry.Name())
			info, statErr := root.Stat(entry.Name())
			if readErr != nil || statErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
				t.Fatal("retained private archive entry lost its bytes or restricted custody", readErr, statErr)
			}
			found[entry.Name()] = privateEntry{mode: info.Mode(), size: info.Size(), changed: info.ModTime(), digest: sha256.Sum256(body)}
			clear(body)
		}
		return found
	}
	terminalPrimary, terminalFiles := readPrimary(), readFiles()
	sameRequest := func(other identity.ExportErasureRequest) bool {
		if !other.Deadline.Equal(request.Deadline) || !other.ReservedAt.Equal(request.ReservedAt) {
			return false
		}
		other.Deadline, other.ReservedAt = request.Deadline, request.ReservedAt
		return other == request
	}
	for range 2 {
		for _, operation := range []func(context.Context, identity.ExportErasureRequest) (identity.ExportErasureResult, error){consumer.ApplyExportErasure, consumer.ExportErasureStatus, consumer.ReconcileExportErasure} {
			if result, err := operation(ctx, request); err != nil || result != done {
				t.Fatal("terminal initial-expiry replay, status, or reconciliation lost the original result", err)
			}
		}
		if replayed, result, err := artifact.Store.ReadScheduledExportErasure(ctx, artifact.Job, artifact.Generation); err != nil || !sameRequest(replayed) || result != done {
			t.Fatal("primary lost the original terminal expiry request", err)
		}
		publication, err := artifact.Store.PublishObject(ctx, artifact.Lease, artifact.Seal)
		replayed, valid := publication.Record()
		if err != nil || !valid || replayed.State != "erased" || replayed.ErasureOperationID != request.OperationID || replayed.ErasureGeneration != request.Generation || !replayed.PublishedAt.Equal(published.PublishedAt) {
			t.Fatal("retained original publication replay replaced terminal expiry custody", err)
		}
		if readPrimary() != terminalPrimary || !reflect.DeepEqual(readFiles(), terminalFiles) || readSubject() != initial {
			t.Fatal("terminal expiry replay changed attempts, neighboring content, fences, or subject authority")
		}
	}
	status, err := artifact.Store.ReadPrivacyExportStatus(ctx, artifact.Job)
	if err != nil || status.Validate() != nil || status.Status != identity.PrivacyExportExpired || status.ErasureStatus != identity.PrivacyExportErasureErased ||
		status.ErasureOperation == nil || status.ErasureOperation.OperationID != request.OperationID || status.ErasureOperation.Generation != request.Generation || status.ErasureOperation.ReconciliationRequired {
		t.Fatal("terminal primary status confused expired download denial with physical erasure", err)
	}
}

func waitReferenceArchivePrimaryExpiry(t *testing.T, ctx context.Context, f liveStores, expiresAt time.Time) {
	t.Helper()
	wait, cancel := context.WithTimeout(ctx, 16*time.Minute)
	defer cancel()
	readTime := func() time.Time {
		t.Helper()
		var now time.Time
		if err := f.pool.Raw().QueryRow(wait, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal("read primary clock without changing original archive expiry", err)
		}
		return now
	}
	now := readTime()
	if !now.Before(expiresAt) || expiresAt.Sub(now) > 15*time.Minute {
		t.Fatal("real expiry wait requires the original authenticated future minimum TTL")
	}
	t.Logf("waiting for original authenticated archive expiry at %s", expiresAt.Format(time.RFC3339Nano))
	for now.Before(expiresAt) {
		remaining := expiresAt.Sub(now) + time.Millisecond
		if remaining > 30*time.Second {
			remaining = 30 * time.Second
		}
		timer := time.NewTimer(remaining)
		select {
		case <-wait.Done():
			timer.Stop()
			t.Fatal("bounded witness ended before primary reached original archive expiry", wait.Err())
		case <-timer.C:
		}
		now = readTime()
	}
}
