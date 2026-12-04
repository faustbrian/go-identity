//go:build integration

package passwordintegration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

const nativePrivacyLocalSealProfile = "privacy-export-local-seal"

func TestNativePrivacyExportLocalSealIntegration(t *testing.T) {
	testPrimaryPasswordCredentialIntegration(t, "identity_test", "", nativePrivacyLocalSealProfile)
}

// The original password-origin queue and native readers supply this archive.
// Explicit absent-owner fixtures do not qualify every production contributor.
func proveNativePrivacyLocalSeal(t *testing.T, ctx context.Context, pool *database.Pool, key identity.PrivacyExportEvidenceKey, intent identity.PrivacyExportRequestCommand, exportID identity.PrivacyExportJobID, registry *kernel.ContributorRegistry) nativePrivacyLocalSealedArtifact {
	t.Helper()
	store, err := kernel.NewPrivacyExportWorkerStore(pool, kernel.PrivacyExportWorkerStoreConfig{
		MaximumDuration: 2 * time.Second, LeaseDuration: 30 * time.Second, JobDuration: time.Minute,
		EvidenceKeys: []identity.PrivacyExportEvidenceKey{key},
	})
	if err != nil {
		t.Fatal("configure native local-seal worker", err)
	}
	reader, err := kernel.NewPrivacyExportWorkerFragmentReader(store, kernel.PrivacyExportWorkerFragmentReaderConfig{
		WrappingKeyReference: "fresh-privacy-queue-test",
		WrappingKeys:         map[string][]byte{"fresh-privacy-queue-test": bytes.Repeat([]byte{80}, 32)},
	})
	if err != nil {
		t.Fatal("reopen original staged-fragment keyring", err)
	}
	job := kernel.PrivacyExportWorkerJobKey{TenantID: intent.Binding.TenantID, UserID: intent.Binding.UserID, ExportID: exportID}
	claim, err := kernel.NewPrivacyExportWorkerClaimID()
	if err != nil {
		t.Fatal("local-seal claim entropy", err)
	}
	lease, err := store.Claim(ctx, job, claim)
	leased, valid := lease.Record()
	if err != nil || !valid || leased.Job != job || leased.ClaimID != claim || leased.Generation != 1 ||
		leased.Snapshot.Record().CommandID != intent.Binding.CommandID {
		t.Fatal("local sealer did not claim the original password-origin queue", err)
	}
	objectID, err := kernel.NewPrivacyExportWorkerObjectID()
	if err != nil {
		t.Fatal("local-seal object entropy", err)
	}

	privateRoot := func() *os.Root {
		t.Helper()
		directory := t.TempDir()
		if err := os.Chmod(directory, 0o700); err != nil {
			t.Fatal("restrict local-seal root", err)
		}
		root, err := os.OpenRoot(directory)
		if err != nil {
			t.Fatal("open private local-seal root", err)
		}
		t.Cleanup(func() {
			if err := root.Close(); err != nil {
				t.Error("close private local-seal root", err)
			}
		})
		return root
	}
	staging, archive := privateRoot(), privateRoot()
	const wrappingReference = "native-local-seal-fixture-v1"
	material := bytes.Repeat([]byte{102}, 32)
	provider, err := keyring.New(map[string][]byte{wrappingReference: material})
	clear(material)
	if err != nil {
		t.Fatal("configure local archive wrapping key", err)
	}
	keys, err := envelope.NewService(provider)
	if err != nil {
		t.Fatal("compose local archive envelope service", err)
	}
	newSealer := func() *reference.LocalPrivacyExportSealer {
		t.Helper()
		sealer, err := reference.NewLocalPrivacyExportSealer(reference.LocalPrivacyExportSealerConfig{
			Store: store, FragmentReader: reader, Registry: registry, StagingRoot: staging, ArchiveRoot: archive,
			Envelope: keys, KeyReferences: map[uint32]string{1: wrappingReference},
		})
		if err != nil {
			t.Fatal("compose trusted native local sealer", err)
		}
		return sealer
	}
	seal, err := newSealer().Seal(ctx, lease, objectID, 1)
	sealed, valid := seal.Record()
	if err != nil || !valid || sealed.Reservation.Job != job || sealed.Reservation.ObjectID != objectID ||
		sealed.Reservation.Generation != leased.Generation || sealed.Reservation.ObjectReferenceDigest != sha256.Sum256([]byte(objectID)) {
		t.Fatal("local sealing did not retain the exact leased object", err)
	}
	name := "object-" + string(objectID)
	original, err := archive.ReadFile(name)
	if err != nil || !bytes.HasPrefix(original, []byte("age-encryption.org/v1\n")) ||
		sealed.Ciphertext.ByteLength != uint64(len(original)) || sealed.Ciphertext.Digest != sha256.Sum256(original) {
		t.Fatal("native seal receipt does not describe the actual encrypted file", err)
	}
	originalInfo, err := archive.Stat(name)
	if err != nil || !originalInfo.Mode().IsRegular() || originalInfo.Mode().Perm()&0o077 != 0 {
		t.Fatal("native archive was not retained as a private regular file", err)
	}

	restarted := newSealer()
	repeated, err := restarted.Seal(ctx, lease, objectID, 1)
	recovered, valid := repeated.Record()
	if err != nil || !valid || recovered != sealed {
		t.Fatal("fresh sealer did not recover the exact committed seal", err)
	}
	unchanged, readErr := archive.ReadFile(name)
	unchangedInfo, statErr := archive.Stat(name)
	if readErr != nil || statErr != nil || !bytes.Equal(unchanged, original) || !os.SameFile(originalInfo, unchangedInfo) {
		t.Fatal("seal recovery replaced the original ciphertext", readErr, statErr)
	}
	if files, err := fs.ReadDir(staging.FS(), "."); err != nil || len(files) != 0 {
		t.Fatal("local sealing retained private staging files", err)
	}

	// Durable sealing cannot authorize a replacement if storage has disappeared.
	const hidden = "temporarily-hidden-original"
	if err := archive.Rename(name, hidden); err != nil {
		t.Fatal("hide only the owned ciphertext fixture", err)
	}
	missing, missingErr := newSealer().Seal(ctx, lease, objectID, 1)
	_, missingValid := missing.Record()
	_, recreatedErr := archive.Stat(name)
	restoreErr := archive.Rename(hidden, name)
	if restoreErr != nil {
		t.Fatal("restore owned ciphertext fixture", restoreErr)
	}
	if missingErr == nil || missingValid || !errors.Is(recreatedErr, os.ErrNotExist) {
		t.Fatal("sealed-object recovery recreated or acknowledged missing ciphertext", missingErr, recreatedErr)
	}

	publication, err := store.PublishObject(ctx, lease, seal)
	published, valid := publication.Record()
	if err != nil || !valid || published.State != "published" || published.PublishedAt.Before(sealed.SealedAt) ||
		published.ErasureOperationID != "" || published.ErasureGeneration != 0 {
		t.Fatal("native publication did not accept the locally sealed object", err)
	}
	var jobState, objectState string
	var receiptWire, manifestWire, ciphertextDigest []byte
	var ciphertextBytes uint64
	if err := pool.Raw().QueryRow(ctx, `SELECT j.status,o.status,j.receipt,o.manifest_record,o.ciphertext_bytes,o.ciphertext_digest
FROM identity.privacy_export_jobs j JOIN identity.privacy_export_objects o USING (tenant_id,user_id,export_id)
WHERE j.tenant_id=$1 AND j.user_id=$2 AND j.export_id=$3 AND o.object_id=$4`,
		string(job.TenantID), string(job.UserID), string(job.ExportID), string(objectID)).Scan(
		&jobState, &objectState, &receiptWire, &manifestWire, &ciphertextBytes, &ciphertextDigest); err != nil {
		t.Fatal("read native local-seal publication", err)
	}
	var admitted identity.PrivacyExportRequestReceipt
	var manifest identity.PrivacyExportSealedManifestRecordV1
	if err := json.Unmarshal(receiptWire, &admitted); err != nil {
		t.Fatal("restore original native queued receipt", err)
	}
	if err := json.Unmarshal(manifestWire, &manifest); err != nil {
		t.Fatal("restore native local-seal manifest", err)
	}
	verified, err := key.VerifyExportManifestV1(admitted, manifest)
	if err != nil || jobState != "ready" || objectState != "published" ||
		manifest.Digest != sealed.ManifestDigest || manifest.SnapshotDigest != leased.Snapshot.Record().Digest ||
		manifest.EncryptionEnvelopeVersion != 1 || manifest.EncryptionKeyVersion != 1 ||
		ciphertextBytes != sealed.Ciphertext.ByteLength || !bytes.Equal(ciphertextDigest, sealed.Ciphertext.Digest[:]) {
		t.Fatal("ready publication lost original admission, exact seal or ciphertext custody", err)
	}
	return nativePrivacyLocalSealedArtifact{
		publication: publication, manifest: verified, snapshot: leased.Snapshot, seal: seal,
		archive: archive, staging: staging, keys: keys, references: map[uint32]string{1: wrappingReference},
		ciphertext: original, fileInfo: originalInfo,
	}
}
