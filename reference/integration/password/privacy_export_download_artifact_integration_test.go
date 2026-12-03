//go:build integration

package passwordintegration_test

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
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

type nativePrivacyDownloadCiphertext struct {
	objectID kernel.PrivacyExportWorkerObjectID
	bytes    []byte
}

// publishNativePrivacyDownloadArtifact advances the original admitted job only
// through native worker custody. Content and archive are deterministic fixtures,
// encrypted with the real local keyring; this is not production renderer proof.
func publishNativePrivacyDownloadArtifact(t *testing.T, ctx context.Context, pool *database.Pool, key identity.PrivacyExportEvidenceKey, admitted identity.PrivacyExportRequestReceipt) (kernel.PrivacyExportWorkerPublication, identity.PrivacyExportSealedManifestV1, nativePrivacyDownloadCiphertext) {
	t.Helper()
	for i, binding := range admitted.Snapshot.Contributors {
		if binding.Checkpoint.Major != 1 || binding.Checkpoint.Minor != 0 || binding.Checkpoint.Position == 0 {
			t.Fatalf("download fixture requires captured checkpoint 1.0 and positive position for contributor %d (%s)", i, binding.ContributorID)
		}
	}
	snapshot, err := key.VerifySnapshotV1(admitted.Snapshot)
	if err != nil || admitted.Status != identity.PrivacyExportQueued {
		t.Fatal("download fixture requires the original authenticated queued receipt", err)
	}
	record := snapshot.Record()
	job := kernel.PrivacyExportWorkerJobKey{TenantID: record.TenantID, UserID: record.SubjectID, ExportID: record.ExportID}
	var retainedReceipt []byte
	var initialState string
	if err := pool.Raw().QueryRow(ctx, `SELECT receipt,status FROM identity.privacy_export_jobs
WHERE tenant_id=$1 AND user_id=$2 AND export_id=$3`, string(job.TenantID), string(job.UserID), string(job.ExportID)).Scan(&retainedReceipt, &initialState); err != nil {
		t.Fatal("read original native queued admission", err)
	}
	wire, err := json.Marshal(admitted)
	if err != nil || initialState != "queued" || !bytes.Equal(retainedReceipt, wire) {
		t.Fatal("download fixture did not receive the exact original retained queued receipt", err)
	}

	store := nativePrivacyWorkerStore(t, pool, key)
	claim, err := kernel.NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal("download worker claim entropy", err)
	}
	lease, err := store.Claim(ctx, job, claim)
	leased, ok := lease.Record()
	if err != nil || !ok || leased.Job != job || leased.ClaimID != claim || leased.Generation != 1 ||
		!reflect.DeepEqual(leased.Snapshot.Record(), record) || leased.MaximumBytes != admitted.MaximumBytes || leased.ArtifactTTL != admitted.ArtifactTTL {
		t.Fatal("claim did not restore the exact original admitted job", err)
	}
	objectID, err := kernel.NewPrivacyExportWorkerObjectID()
	if err != nil {
		t.Fatal("download object entropy", err)
	}
	reservation, err := store.ReserveObject(ctx, lease, objectID)
	reserved, ok := reservation.Record()
	if err != nil || !ok || reserved.Job != job || reserved.ObjectID != objectID || reserved.Generation != leased.Generation ||
		reserved.ObjectReferenceDigest != sha256.Sum256([]byte(objectID)) {
		t.Fatal("reserve did not retain the exact native object generation", err)
	}

	var fragments []identity.PrivacyExportFragmentV1
	var contents []json.RawMessage
	remaining := admitted.MaximumBytes
	for _, binding := range record.Contributors {
		content, err := json.Marshal(struct {
			Contributor string
			Checkpoint  identity.PrivacyExportCheckpointV1
		}{Contributor: binding.ContributorID, Checkpoint: binding.Checkpoint})
		if err != nil {
			t.Fatal("encode deterministic download fragment fixture", err)
		}
		fragment := identity.PrivacyExportFragmentV1{
			ExportID: record.ExportID, TenantID: record.TenantID, SubjectID: record.SubjectID, CommandID: record.CommandID,
			PrivacyEpoch: record.PrivacyEpoch, EvidenceKeyVersion: record.EvidenceKeyVersion, SnapshotDigest: record.Digest,
			ContributorID: binding.ContributorID, ContractMajor: binding.ContractMajor, ContractMinor: binding.ContractMinor,
			ProjectionID: binding.ProjectionID, ScopeKeyDigest: binding.ScopeKeyDigest,
			RequestedCheckpoint: binding.Checkpoint, ObservedCheckpoint: binding.Checkpoint, SchemaMajor: 1,
			Classification: identity.PrivacyExportFragmentData, ContentLength: uint64(len(content)), ContentDigest: sha256.Sum256(content),
		}
		if err := snapshot.ValidateFragment(fragment, content, remaining); err != nil {
			t.Fatal("deterministic fragment fixture lost its ordered captured checkpoint or byte bound", err)
		}
		remaining -= fragment.ContentLength
		fragments = append(fragments, fragment)
		contents = append(contents, content)
	}
	archive, err := json.Marshal(contents)
	if err != nil || uint64(len(archive)) > admitted.MaximumBytes {
		t.Fatal("deterministic archive fixture exceeds original admission", err)
	}
	const archiveKey = "native-download-archive-fixture"
	material := bytes.Repeat([]byte{101}, 32)
	provider, err := keyring.New(map[string][]byte{archiveKey: material})
	clear(material)
	if err != nil {
		t.Fatal("compose test-only native download wrapping key", err)
	}
	crypto, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal("compose actual archive envelope encryption", err)
	}
	aad, err := envelope.NewContext(map[string]string{
		"purpose": "native-privacy-download-fixture", "export": string(record.ExportID), "object": string(objectID),
	})
	if err != nil {
		t.Fatal("bind fixture ciphertext to the original reserved object", err)
	}
	encrypted, err := crypto.Encrypt(ctx, envelope.EncryptRequest{Plaintext: archive, KeyReference: archiveKey, Context: aad})
	if err != nil {
		t.Fatal("encrypt deterministic archive fixture", err)
	}
	encryptedBytes, err := encrypted.MarshalBinary()
	if err != nil || uint64(len(encryptedBytes)) > admitted.MaximumBytes || len(encryptedBytes) <= len(archive) {
		t.Fatal("real encrypted archive fixture violates original byte bounds", err)
	}
	parsed, err := envelope.ParseEnvelope(encryptedBytes)
	if err != nil {
		t.Fatal("parse retained fixture ciphertext", err)
	}
	plaintext, err := crypto.Decrypt(ctx, envelope.DecryptRequest{Envelope: parsed, Context: aad})
	matchesArchive := bytes.Equal(plaintext, archive)
	clear(plaintext)
	if err != nil || !matchesArchive {
		t.Fatal("retained ciphertext does not authenticate the exact fixture archive", err)
	}
	var now time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal("read native manifest creation time", err)
	}
	if now.Before(reserved.ReservedAt) || !now.Before(leased.LeaseUntil) {
		t.Fatal("download fixture lost its current native reservation window")
	}
	manifest, err := key.SealExportManifestV1(admitted, identity.PrivacyExportSealedManifestSpecV1{
		Fragments: fragments, ArchiveDigest: sha256.Sum256(archive), ArchiveByteLength: uint64(len(archive)),
		EncryptionEnvelopeVersion: 1, EncryptionKeyVersion: 1, ObjectReferenceDigest: reserved.ObjectReferenceDigest,
		CreatedAtMicroseconds: now.UnixMicro(), ExpiresAtMicroseconds: now.UnixMicro() + admitted.ArtifactTTL.Microseconds(),
	})
	if err != nil || !manifest.Valid() {
		t.Fatal("seal deterministic download manifest against original admission", err)
	}
	ciphertext := kernel.PrivacyExportWorkerCiphertextReceipt{
		ByteLength: uint64(len(encryptedBytes)), Digest: sha256.Sum256(encryptedBytes),
	}
	seal, err := store.SealObject(ctx, lease, reservation, manifest, ciphertext)
	sealed, ok := seal.Record()
	if err != nil || !ok || sealed.Reservation != reserved || sealed.ManifestDigest != manifest.Record().Digest || sealed.Ciphertext != ciphertext {
		t.Fatal("native seal did not retain the exact manifest and ciphertext fixture", err)
	}
	publication, err := store.PublishObject(ctx, lease, seal)
	published, ok := publication.Record()
	if err != nil || !ok || published.State != "published" || published.PublishedAt.Before(sealed.SealedAt) || published.ErasureOperationID != "" || published.ErasureGeneration != 0 {
		t.Fatal("native publication did not make the original sealed job ready", err)
	}

	var storedObject, jobGeneration, objectGeneration, storedClaim, jobState, objectState, ciphertextBytes string
	var manifestWire, manifestDigest, referenceDigest, ciphertextDigest []byte
	var sealedAt, publishedAt time.Time
	if err := pool.Raw().QueryRow(ctx, `SELECT o.object_id,j.worker_generation::text,o.worker_generation::text,j.worker_claim_id,
j.status,o.status,o.manifest_record,o.manifest_digest,o.object_ref_digest,o.ciphertext_bytes::text,o.ciphertext_digest,o.sealed_at,o.published_at
FROM identity.privacy_export_jobs j JOIN identity.privacy_export_objects o USING (tenant_id,user_id,export_id)
WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.export_id=$3 AND o.object_id=$4`,
		string(job.TenantID), string(job.UserID), string(job.ExportID), string(objectID)).Scan(
		&storedObject, &jobGeneration, &objectGeneration, &storedClaim, &jobState, &objectState, &manifestWire, &manifestDigest,
		&referenceDigest, &ciphertextBytes, &ciphertextDigest, &sealedAt, &publishedAt); err != nil {
		t.Fatal("read native publication physical metadata", err)
	}
	var durable identity.PrivacyExportSealedManifestRecordV1
	if err := json.Unmarshal(manifestWire, &durable); err != nil || !reflect.DeepEqual(durable, manifest.Record()) {
		t.Fatal("native publication changed the exact manifest, captured checkpoints or key versions", err)
	}
	if _, err := key.VerifyExportManifestV1(admitted, durable); err != nil {
		t.Fatal("durable native manifest lost original receipt authentication", err)
	}
	if storedObject != string(objectID) || jobGeneration != strconv.FormatUint(leased.Generation, 10) || objectGeneration != jobGeneration ||
		storedClaim != string(claim) || jobState != "ready" || objectState != "published" ||
		!bytes.Equal(manifestDigest, durable.Digest[:]) || !bytes.Equal(referenceDigest, reserved.ObjectReferenceDigest[:]) ||
		ciphertextBytes != strconv.FormatUint(ciphertext.ByteLength, 10) || !bytes.Equal(ciphertextDigest, ciphertext.Digest[:]) ||
		!sealedAt.Equal(sealed.SealedAt) || !publishedAt.Equal(published.PublishedAt) {
		t.Fatal("physical native publication lost exact generation, object, digest, ciphertext or custody times")
	}
	return publication, manifest, nativePrivacyDownloadCiphertext{objectID: objectID, bytes: encryptedBytes}
}
