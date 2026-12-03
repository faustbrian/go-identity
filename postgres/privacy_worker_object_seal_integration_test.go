//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// Compose retained plaintext metadata with real primary custody. The ciphertext
// receipt is an opaque component fixture at the trusted storage-writer seam;
// this test performs no encryption, external storage, publication or download.
func provePrivacyObjectSeal(t *testing.T, ctx context.Context, pool *database.Pool, store *PrivacyExportWorkerStore, lease PrivacyExportWorkerLease, reservation PrivacyExportWorkerObjectReservation, receipt identity.PrivacyExportRequestReceipt, key identity.PrivacyExportEvidenceKey, spec identity.PrivacyExportSealedManifestSpecV1) (PrivacyExportWorkerObjectSeal, identity.PrivacyExportSealedManifestRecordV1) {
	t.Helper()
	leased, ok := lease.Record()
	if !ok {
		t.Fatal("seal fixture requires a committed original lease")
	}
	reserved, ok := reservation.Record()
	if !ok || reservation.AlreadySealed() || reserved.Job != leased.Job || reserved.Generation != leased.Generation {
		t.Fatal("seal fixture requires the exact retained reservation")
	}
	job := leased.Job
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("read primary artifact creation time", err)
	}
	if now.Before(reserved.ReservedAt) || !now.Before(leased.LeaseUntil) {
		t.Fatal("seal fixture lost its live reservation window")
	}
	spec.ObjectReferenceDigest = reserved.ObjectReferenceDigest
	spec.CreatedAtMicroseconds = reserved.ReservedAt.UnixMicro()
	spec.ExpiresAtMicroseconds = spec.CreatedAtMicroseconds + receipt.ArtifactTTL.Microseconds()
	manifest, err := key.SealExportManifestV1(receipt, spec)
	if err != nil {
		t.Fatal("authenticate actual retained portable archive metadata", err)
	}
	manifestRecord := manifest.Record()
	ciphertext := PrivacyExportWorkerCiphertextReceipt{
		ByteLength: spec.ArchiveByteLength + 32,
		Digest:     sha256.Sum256([]byte("opaque-component-ciphertext-receipt")),
	}
	if ciphertext.ByteLength > receipt.MaximumBytes {
		t.Fatal("component ciphertext fixture exceeds the original admission")
	}

	readCustody := func(t *testing.T) (string, string, int) {
		t.Helper()
		var object, worker string
		var count int
		if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(o)::text FROM identity.privacy_export_objects o
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 AND worker_generation=$4::numeric`,
			string(job.TenantID), string(job.UserID), string(job.ExportID), strconv.FormatUint(leased.Generation, 10)).Scan(&object); err != nil {
			t.Fatal("read exact retained object custody", err)
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(j)::text FROM identity.privacy_export_jobs j
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(job.TenantID), string(job.UserID), string(job.ExportID)).Scan(&worker); err != nil {
			t.Fatal("read exact retained job state", err)
		}
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.privacy_export_objects`).Scan(&count); err != nil {
			t.Fatal("read retained object count", err)
		}
		return object, worker, count
	}
	objectBefore, workerBefore, countBefore := readCustody(t)
	assertUnchanged := func(t *testing.T) {
		t.Helper()
		object, worker, count := readCustody(t)
		if object != objectBefore || worker != workerBefore || count != countBefore {
			t.Fatal("denied seal or exact retry changed retained custody or job state")
		}
	}
	deny := func(t *testing.T, selectedLease PrivacyExportWorkerLease, selectedReservation PrivacyExportWorkerObjectReservation, selectedManifest identity.PrivacyExportSealedManifestV1, selectedCiphertext PrivacyExportWorkerCiphertextReceipt) {
		t.Helper()
		result, err := store.SealObject(ctx, selectedLease, selectedReservation, selectedManifest, selectedCiphertext)
		if _, ok := result.Record(); err == nil || ok {
			t.Fatal("ineligible seal returned committed object custody", err)
		}
		assertUnchanged(t)
	}
	sealSpec := func(t *testing.T, admission identity.PrivacyExportRequestReceipt, changed identity.PrivacyExportSealedManifestSpecV1) identity.PrivacyExportSealedManifestV1 {
		t.Helper()
		result, err := key.SealExportManifestV1(admission, changed)
		if err != nil || !result.Valid() {
			t.Fatal("denial fixture must remain an authenticated typed manifest", err)
		}
		return result
	}

	t.Run("seal rejects a different reserved object reference", func(t *testing.T) {
		changed := spec
		changed.ObjectReferenceDigest = sha256.Sum256([]byte("other-component-object-reference"))
		deny(t, lease, reservation, sealSpec(t, receipt, changed), ciphertext)
	})
	t.Run("typed manifest does not replace original admitted policy", func(t *testing.T) {
		otherAdmission := receipt
		otherAdmission.MaximumBytes--
		otherManifest := sealSpec(t, otherAdmission, spec)
		if otherManifest.Record().Digest == manifestRecord.Digest {
			t.Fatal("changed admission fixture did not change its authenticated digest")
		}
		deny(t, lease, reservation, otherManifest, ciphertext)
	})
	t.Run("typed manifest does not replace original authority version", func(t *testing.T) {
		otherAdmission := receipt
		otherAdmission.ExpectedAuthorityVersion++
		deny(t, lease, reservation, sealSpec(t, otherAdmission, spec), ciphertext)
	})
	t.Run("manifest created before reservation cannot seal", func(t *testing.T) {
		changed := spec
		changed.CreatedAtMicroseconds = reserved.ReservedAt.UnixMicro() - 1
		changed.ExpiresAtMicroseconds = changed.CreatedAtMicroseconds + receipt.ArtifactTTL.Microseconds()
		if changed.CreatedAtMicroseconds < receipt.Snapshot.RequestedAtMicroseconds {
			t.Fatal("reservation fixture has no representable earlier admitted instant")
		}
		deny(t, lease, reservation, sealSpec(t, receipt, changed), ciphertext)
	})
	for _, invalid := range []struct {
		name   string
		change func(*PrivacyExportWorkerCiphertextReceipt)
	}{
		{"zero ciphertext bytes", func(r *PrivacyExportWorkerCiphertextReceipt) { r.ByteLength = 0 }},
		{"ciphertext no larger than plaintext", func(r *PrivacyExportWorkerCiphertextReceipt) { r.ByteLength = spec.ArchiveByteLength }},
		{"ciphertext shorter than plaintext", func(r *PrivacyExportWorkerCiphertextReceipt) { r.ByteLength = spec.ArchiveByteLength - 1 }},
		{"ciphertext exceeds original admission", func(r *PrivacyExportWorkerCiphertextReceipt) { r.ByteLength = receipt.MaximumBytes + 1 }},
		{"zero ciphertext digest", func(r *PrivacyExportWorkerCiphertextReceipt) { r.Digest = [32]byte{} }},
		{"empty ciphertext digest", func(r *PrivacyExportWorkerCiphertextReceipt) { r.Digest = sha256.Sum256(nil) }},
	} {
		t.Run(invalid.name, func(t *testing.T) {
			changed := ciphertext
			invalid.change(&changed)
			deny(t, lease, reservation, manifest, changed)
		})
	}
	otherObjectID, err := NewPrivacyExportWorkerObjectID()
	if err != nil {
		t.Fatal("foreign seal object fixture entropy", err)
	}
	for _, invalid := range []struct {
		name   string
		change func(*PrivacyExportWorkerObjectReservationRecord)
	}{
		{"reservation object ID", func(r *PrivacyExportWorkerObjectReservationRecord) { r.ObjectID = otherObjectID }},
		{"reservation generation", func(r *PrivacyExportWorkerObjectReservationRecord) { r.Generation++ }},
		{"reservation reference digest", func(r *PrivacyExportWorkerObjectReservationRecord) { r.ObjectReferenceDigest[0] ^= 1 }},
		{"reservation creation time", func(r *PrivacyExportWorkerObjectReservationRecord) {
			r.ReservedAt = r.ReservedAt.Add(-time.Microsecond)
		}},
	} {
		t.Run("seal rejects changed "+invalid.name, func(t *testing.T) {
			changed := reservation
			invalid.change(&changed.value)
			deny(t, lease, changed, manifest, ciphertext)
		})
	}

	rendered := PrivacyExportWorkerRenderedArtifact{
		Archive:   identity.PrivacyExportPortableArchiveV1{ByteLength: spec.ArchiveByteLength, Digest: spec.ArchiveDigest},
		Fragments: spec.Fragments, EncryptionKeyVersion: spec.EncryptionKeyVersion,
	}
	t.Run("derived seal rejects a changed retained contributor", func(t *testing.T) {
		wrong := rendered
		wrong.Fragments = append([]identity.PrivacyExportFragmentV1(nil), rendered.Fragments...)
		wrong.Fragments[0].ObservedCheckpoint.Position++
		out, err := store.SealRenderedObject(ctx, lease, reservation, wrong, ciphertext)
		if _, ok := out.Record(); err == nil || ok {
			t.Fatal("derived seal accepted a different observed checkpoint")
		}
		assertUnchanged(t)
	})
	started := time.Now()
	sealed, err := store.SealRenderedObject(ctx, lease, reservation, rendered, ciphertext)
	t.Logf("first native SealRenderedObject elapsed=%s, including committed primary transaction and retained manifest derivation", time.Since(started))
	if err != nil {
		t.Fatal("seal exact retained archive under original live admission", err)
	}
	sealedRecord, ok := sealed.Record()
	matchesReservation := func(got PrivacyExportWorkerObjectReservationRecord) bool {
		return got.Job == reserved.Job && got.ObjectID == reserved.ObjectID && got.Generation == reserved.Generation &&
			got.ObjectReferenceDigest == reserved.ObjectReferenceDigest && got.ReservedAt.Equal(reserved.ReservedAt)
	}
	if !ok || !matchesReservation(sealedRecord.Reservation) || sealedRecord.ManifestDigest != manifestRecord.Digest ||
		sealedRecord.Ciphertext != ciphertext || sealedRecord.SealedAt.Before(reserved.ReservedAt) ||
		sealedRecord.SealedAt.UnixMicro() < spec.CreatedAtMicroseconds || sealedRecord.SealedAt.UnixMicro() >= spec.ExpiresAtMicroseconds {
		t.Fatal("seal result lost original reservation, manifest, ciphertext or valid seal time")
	}
	var objectID, generation, objectStatus, workerStatus, ciphertextBytes string
	var referenceDigest, storedManifest, storedManifestDigest, ciphertextDigest []byte
	var createdAt, sealedAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT object_id,worker_generation::text,object_ref_digest,created_at,status,
manifest_record,manifest_digest,ciphertext_bytes::text,ciphertext_digest,sealed_at
FROM identity.privacy_export_objects WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`,
		string(job.TenantID), string(job.UserID), string(job.ExportID)).Scan(&objectID, &generation, &referenceDigest, &createdAt,
		&objectStatus, &storedManifest, &storedManifestDigest, &ciphertextBytes, &ciphertextDigest, &sealedAt); err != nil {
		t.Fatal("read durable sealed object metadata", err)
	}
	var decoded identity.PrivacyExportSealedManifestRecordV1
	if err := json.Unmarshal(storedManifest, &decoded); err != nil || !reflect.DeepEqual(decoded, manifestRecord) {
		t.Fatal("durable object omitted or changed the exact authenticated manifest", err)
	}
	if _, err := key.VerifyExportManifestV1(receipt, decoded); err != nil {
		t.Fatal("durable manifest cannot be authenticated against original admission", err)
	}
	if objectID != string(reserved.ObjectID) || generation != strconv.FormatUint(reserved.Generation, 10) ||
		!bytes.Equal(referenceDigest, reserved.ObjectReferenceDigest[:]) || !createdAt.Equal(reserved.ReservedAt) || objectStatus != "sealed" ||
		!bytes.Equal(storedManifestDigest, manifestRecord.Digest[:]) || ciphertextBytes != strconv.FormatUint(ciphertext.ByteLength, 10) ||
		!bytes.Equal(ciphertextDigest, ciphertext.Digest[:]) || !sealedAt.Equal(sealedRecord.SealedAt) {
		t.Fatal("durable seal did not retain the exact object, generation, cryptographic bindings and original times")
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT status FROM identity.privacy_export_jobs WHERE export_id=$1`, string(job.ExportID)).Scan(&workerStatus); err != nil || workerStatus != "running" {
		t.Fatal("object seal published or terminalized the job", err)
	}
	objectBefore, workerBefore, countBefore = readCustody(t)
	t.Run("retry reopens the original reservation after the seal committed", func(t *testing.T) {
		reopened, err := store.ReserveObject(ctx, lease, reserved.ObjectID)
		record, ok := reopened.Record()
		if err != nil || !ok || !reopened.AlreadySealed() || !matchesReservation(record) {
			t.Fatal("original worker could not recover the reservation preceding its committed seal", err)
		}
		assertUnchanged(t)
	})
	t.Run("derived exact retry retains original committed seal", func(t *testing.T) {
		retry, err := store.SealRenderedObject(ctx, lease, reservation, rendered, ciphertext)
		recorded, ok := retry.Record()
		if err != nil || !ok || recorded.ManifestDigest != sealedRecord.ManifestDigest || !recorded.SealedAt.Equal(sealedRecord.SealedAt) || recorded.Ciphertext != ciphertext {
			t.Fatal("derived exact retry changed the original seal or time", err)
		}
		assertUnchanged(t)
	})
	t.Run("exact seal retry retains original sealed time", func(t *testing.T) {
		for sample := range 3 {
			started := time.Now()
			retry, err := store.SealObject(ctx, lease, reservation, manifest, ciphertext)
			t.Logf("native SealObject exact retry %d elapsed=%s, including primary read-back; no write", sample+1, time.Since(started))
			retryRecord, ok := retry.Record()
			if err != nil || !ok || !matchesReservation(retryRecord.Reservation) || retryRecord.ManifestDigest != sealedRecord.ManifestDigest ||
				retryRecord.Ciphertext != ciphertext || !retryRecord.SealedAt.Equal(sealedRecord.SealedAt) {
				t.Fatal("exact retry changed sealed custody or original seal time", err)
			}
		}
		assertUnchanged(t)
	})
	t.Run("another valid manifest cannot replace a seal", func(t *testing.T) {
		changed := spec
		changed.ArchiveDigest[0] ^= 1
		deny(t, lease, reservation, sealSpec(t, receipt, changed), ciphertext)
	})
	t.Run("another ciphertext digest cannot replace a seal", func(t *testing.T) {
		changed := ciphertext
		changed.Digest[0] ^= 1
		deny(t, lease, reservation, manifest, changed)
	})
	t.Run("another ciphertext length cannot replace a seal", func(t *testing.T) {
		changed := ciphertext
		changed.ByteLength++
		deny(t, lease, reservation, manifest, changed)
	})
	other, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal("foreign seal scope fixture entropy", err)
	}
	otherClaim, err := NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal("foreign seal claim fixture entropy", err)
	}
	for _, invalid := range []struct {
		name   string
		change func(*PrivacyExportWorkerLeaseRecord)
	}{
		{"claim", func(r *PrivacyExportWorkerLeaseRecord) { r.ClaimID = otherClaim }},
		{"generation", func(r *PrivacyExportWorkerLeaseRecord) { r.Generation++ }},
		{"tenant", func(r *PrivacyExportWorkerLeaseRecord) { r.Job.TenantID = identity.TenantID(other) }},
		{"subject", func(r *PrivacyExportWorkerLeaseRecord) { r.Job.UserID = identity.UserID(other) }},
		{"export", func(r *PrivacyExportWorkerLeaseRecord) { r.Job.ExportID = identity.PrivacyExportJobID(other) }},
	} {
		t.Run("sealed retry denies changed lease "+invalid.name, func(t *testing.T) {
			changed := lease
			invalid.change(&changed.value)
			deny(t, changed, reservation, manifest, ciphertext)
		})
	}
	t.Run("sealed retry denies an exact expired original lease", func(t *testing.T) {
		expired := lease
		if err := pool.Raw().QueryRow(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=requested_at+interval '1 microsecond'
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3 RETURNING worker_lease_until`,
			string(job.TenantID), string(job.UserID), string(job.ExportID)).Scan(&expired.value.LeaseUntil); err != nil {
			t.Fatal("expire original seal fixture lease", err)
		}
		defer func() {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.privacy_export_jobs SET worker_lease_until=$4
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(job.TenantID), string(job.UserID), string(job.ExportID), leased.LeaseUntil); err != nil {
				t.Error("restore original seal fixture lease", err)
			}
			objectBefore, workerBefore, countBefore = readCustody(t)
		}()
		objectBefore, workerBefore, countBefore = readCustody(t)
		deny(t, expired, reservation, manifest, ciphertext)
	})
	for _, field := range []string{"version", "authority_version", "privacy_epoch"} {
		t.Run("sealed retry denies advanced primary "+field, func(t *testing.T) {
			var original string
			if err := pool.Raw().QueryRow(ctx, "SELECT "+field+"::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2",
				string(job.TenantID), string(job.UserID)).Scan(&original); err != nil {
				t.Fatal("read original primary seal fence", err)
			}
			if _, err := pool.Raw().Exec(ctx, "UPDATE identity.users SET "+field+"="+field+"+1 WHERE tenant_id=$1 AND user_id=$2",
				string(job.TenantID), string(job.UserID)); err != nil {
				t.Fatal("advance original primary seal fence", err)
			}
			defer func() {
				if _, err := pool.Raw().Exec(ctx, "UPDATE identity.users SET "+field+"=$3::text::numeric WHERE tenant_id=$1 AND user_id=$2",
					string(job.TenantID), string(job.UserID), original); err != nil {
					t.Error("restore original primary seal fence", err)
				}
			}()
			deny(t, lease, reservation, manifest, ciphertext)
		})
	}
	assertUnchanged(t)
	return sealed, manifestRecord
}
