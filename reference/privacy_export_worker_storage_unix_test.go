//go:build darwin || linux

package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
	secretenvelope "github.com/faustbrian/go-secret-envelope/v2"
)

func TestPrivacyExportWorkerStorageInstallsCanonicalArchiveAndRecoversOriginalCiphertext(t *testing.T) {
	assembly := privacyExportAssemblyFixture(t)
	staging, stagingDirectory := privacyArchiveFileStoreTestRoot(t)
	writer, _, directory := privacyArchiveHoldFenceTestStores(t)
	cipher := newPrivacyArchiveCipherFixture(t)
	cipher.provider.provider = privacyArchiveInstallObservingProvider{
		KeyProvider: cipher.provider.provider,
		beforeWrap: func() {
			privacyDownloadAssertNoFiles(t, directory)
			privacyDownloadAssertNoFiles(t, stagingDirectory)
		},
	}
	binding := privacyArchiveCipherBinding{Snapshot: assembly.spec.Snapshot, KeyVersion: 7, MaximumBytes: assembly.spec.MaximumBytes}
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	prepared := privacyExportWorkerStoragePrepare(t, staging, assembly)
	receipt, err := writer.installPreparedArchive(t.Context(), staging, object, cipher.cipher, binding, prepared)
	if err != nil {
		t.Fatal("install verified canonical archive:", err)
	}
	if cipher.provider.wraps != 1 {
		t.Fatal("first installation did not encrypt exactly one archive")
	}
	privacyDownloadAssertNoFiles(t, stagingDirectory)
	original, err := writer.root.ReadFile("object-" + string(object))
	if err != nil || len(original) == 0 || bytes.Contains(original, assembly.canonical) || receipt != privacyArchiveFileStoreTestReceipt(original) {
		t.Fatal("receipt does not describe the exact retained ciphertext:", err)
	}
	originalInfo, err := writer.root.Stat("object-" + string(object))
	if err != nil {
		t.Fatal(err)
	}
	reader, err := writer.open(t.Context(), object, receipt)
	if err != nil {
		t.Fatal("reopen installed encrypted archive:", err)
	}
	var recovered bytes.Buffer
	decryptErr := cipher.cipher.decrypt(t.Context(), &recovered, reader, binding, privacyArchiveExpected(assembly.canonical))
	closeErr := reader.Close()
	if decryptErr != nil || closeErr != nil || !bytes.Equal(recovered.Bytes(), assembly.canonical) || sha256.Sum256(recovered.Bytes()) != assembly.archive.Digest {
		t.Fatal("filesystem roundtrip changed the exact original canonical bytes:", decryptErr, closeErr)
	}
	if err := prepared.Close(); err != nil {
		t.Fatal(err)
	}

	restarted := privacyArchiveHoldFenceTestOpen(t, directory)
	restartedCipher := newPrivacyArchiveCipherFixture(t)
	freshPreparation := privacyExportWorkerStoragePrepare(t, staging, assembly)
	recoveredReceipt, err := restarted.installPreparedArchive(t.Context(), staging, object, restartedCipher.cipher, binding, freshPreparation)
	if err != nil || recoveredReceipt != receipt {
		t.Fatal("fresh worker could not recover the original ciphertext receipt:", err)
	}
	if restartedCipher.provider.wraps != 0 {
		t.Fatal("restart encrypted a replacement instead of authenticating the retained object")
	}
	privacyExportWorkerStorageAssertUnchanged(t, restarted, object, original, originalInfo)
	privacyDownloadAssertNoFiles(t, stagingDirectory)
}

func TestPrivacyExportWorkerStorageRejectsConflictingRetainedArchiveWithoutRewrite(t *testing.T) {
	for _, mode := range []string{"corrupt ciphertext", "wrong snapshot", "wrong archive", "wrong key version"} {
		t.Run(mode, func(t *testing.T) {
			assembly := privacyExportAssemblyFixture(t)
			staging, stagingDirectory := privacyArchiveFileStoreTestRoot(t)
			writer, _, directory := privacyArchiveHoldFenceTestStores(t)
			cipher := newPrivacyArchiveCipherFixture(t)
			binding := privacyArchiveCipherBinding{Snapshot: assembly.spec.Snapshot, KeyVersion: 7, MaximumBytes: assembly.spec.MaximumBytes}
			const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
			if _, err := writer.installPreparedArchive(t.Context(), staging, object, cipher.cipher, binding, privacyExportWorkerStoragePrepare(t, staging, assembly)); err != nil {
				t.Fatal("install original archive before conflict:", err)
			}
			retained, err := writer.root.ReadFile("object-" + string(object))
			if err != nil {
				t.Fatal(err)
			}
			prepared := privacyExportWorkerStoragePrepare(t, staging, assembly)
			switch mode {
			case "corrupt ciphertext":
				retained[len(retained)/2] ^= 0x40
				file, err := writer.root.OpenFile("object-"+string(object), os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				_, writeErr := file.WriteAt(retained, 0)
				if closeErr := file.Close(); writeErr != nil || closeErr != nil {
					t.Fatal("corrupt only the fixture ciphertext:", writeErr, closeErr)
				}
			case "wrong snapshot":
				binding.Snapshot = privacyArchiveTestSnapshot(t, func(spec *identity.PrivacyExportSnapshotSpecV1) { spec.PrivacyEpoch++ })
			case "wrong archive":
				prepared.archive.Digest[0] ^= 1
			case "wrong key version":
				binding.KeyVersion = 8
			}
			info, err := writer.root.Stat("object-" + string(object))
			if err != nil {
				t.Fatal(err)
			}
			restarted := privacyArchiveHoldFenceTestOpen(t, directory)
			restartedCipher := newPrivacyArchiveCipherFixture(t)
			if receipt, err := restarted.installPreparedArchive(t.Context(), staging, object, restartedCipher.cipher, binding, prepared); err == nil || receipt != (privacyArchiveObjectReceipt{}) {
				t.Fatal("conflicting retained archive received an installation receipt:", err)
			}
			if restartedCipher.provider.wraps != 0 {
				t.Fatal("conflicting retained archive triggered fresh encryption")
			}
			privacyExportWorkerStorageAssertUnchanged(t, restarted, object, retained, info)
			privacyDownloadAssertNoFiles(t, stagingDirectory)
		})
	}
}

func TestPrivacyExportWorkerStorageFailedEncryptionDoesNotTouchDurableFiles(t *testing.T) {
	for _, mode := range []string{"wrapping failure", "wrong plaintext digest", "ciphertext limit"} {
		t.Run(mode, func(t *testing.T) {
			assembly := privacyExportAssemblyFixture(t)
			staging, stagingDirectory := privacyArchiveFileStoreTestRoot(t)
			root, directory := privacyArchiveFileStoreTestRoot(t)
			store, err := newPrivacyArchiveFileStore(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			cipher := newPrivacyArchiveCipherFixture(t)
			binding := privacyArchiveCipherBinding{Snapshot: assembly.spec.Snapshot, KeyVersion: 7, MaximumBytes: assembly.spec.MaximumBytes}
			prepared := privacyExportWorkerStoragePrepare(t, staging, assembly)
			switch mode {
			case "wrapping failure":
				cipher.provider.resolveTo = "archive-key-v2"
			case "wrong plaintext digest":
				prepared.archive.Digest[0] ^= 1
			case "ciphertext limit":
				binding.MaximumBytes = assembly.archive.ByteLength
			}
			const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
			if receipt, err := store.installPreparedArchive(t.Context(), staging, object, cipher.cipher, binding, prepared); err == nil || receipt != (privacyArchiveObjectReceipt{}) {
				t.Fatal("failed encryption received an installation receipt:", err)
			}
			privacyDownloadAssertNoFiles(t, directory)
			privacyDownloadAssertNoFiles(t, stagingDirectory)
		})
	}
}

func TestPrivacyExportWorkerStorageErasurePermanentlyDeniesReinstallation(t *testing.T) {
	assembly := privacyExportAssemblyFixture(t)
	staging, stagingDirectory := privacyArchiveFileStoreTestRoot(t)
	writer, eraser, directory := privacyArchiveHoldFenceTestStores(t)
	cipher := newPrivacyArchiveCipherFixture(t)
	binding := privacyArchiveCipherBinding{Snapshot: assembly.spec.Snapshot, KeyVersion: 7, MaximumBytes: assembly.spec.MaximumBytes}
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	if _, err := writer.installPreparedArchive(t.Context(), staging, object, cipher.cipher, binding, privacyExportWorkerStoragePrepare(t, staging, assembly)); err != nil {
		t.Fatal("install before erasure:", err)
	}
	record := assembly.spec.Snapshot.Record()
	if err := eraser.recordErasureHold(t.Context(), record.TenantID, record.SubjectID, 7, false); err != nil {
		t.Fatal("record synthetic unheld version:", err)
	}
	if err := eraser.eraseWithHoldFence(t.Context(), record.TenantID, record.SubjectID, 7, object); err != nil {
		t.Fatal("close writing and erase original archive:", err)
	}
	for _, store := range []*privacyArchiveFileStore{writer, privacyArchiveHoldFenceTestOpen(t, directory)} {
		prepared := privacyExportWorkerStoragePrepare(t, staging, assembly)
		if receipt, err := store.installPreparedArchive(t.Context(), staging, object, cipher.cipher, binding, prepared); err == nil || receipt != (privacyArchiveObjectReceipt{}) {
			t.Fatal("permanently erased reservation admitted reinstallation:", err)
		}
		privacyArchiveErasureAssertAbsent(t, store.root, object)
		privacyArchiveObjectFenceAssertErased(t, store, object)
		privacyDownloadAssertNoFiles(t, stagingDirectory)
	}
}

func TestPrivacyExportWorkerStorageRecoveryRechecksFenceAfterUnwrap(t *testing.T) {
	assembly := privacyExportAssemblyFixture(t)
	staging, _ := privacyArchiveFileStoreTestRoot(t)
	writer, eraser, _ := privacyArchiveHoldFenceTestStores(t)
	cipher := newPrivacyArchiveCipherFixture(t)
	binding := privacyArchiveCipherBinding{Snapshot: assembly.spec.Snapshot, KeyVersion: 7, MaximumBytes: assembly.spec.MaximumBytes}
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	if _, err := writer.installPreparedArchive(t.Context(), staging, object, cipher.cipher, binding, privacyExportWorkerStoragePrepare(t, staging, assembly)); err != nil {
		t.Fatal("install before recovery race", err)
	}
	record := assembly.spec.Snapshot.Record()
	if err := eraser.recordErasureHold(t.Context(), record.TenantID, record.SubjectID, 7, false); err != nil {
		t.Fatal("record synthetic unheld version", err)
	}
	erasedDuringUnwrap := false
	cipher.provider.provider = privacyArchiveInstallObservingProvider{
		KeyProvider: cipher.provider.provider,
		beforeUnwrap: func() {
			if err := eraser.eraseWithHoldFence(t.Context(), record.TenantID, record.SubjectID, 7, object); err != nil {
				t.Fatal("recovery held the file fence across provider unwrap", err)
			}
			erasedDuringUnwrap = true
		},
	}
	resumed := privacyExportWorkerStoragePrepare(t, staging, assembly)
	if receipt, err := writer.installPreparedArchive(t.Context(), staging, object, cipher.cipher, binding, resumed); err == nil || receipt != (privacyArchiveObjectReceipt{}) || !erasedDuringUnwrap {
		t.Fatal("recovery acknowledged an object erased during unwrap", err)
	}
	privacyArchiveObjectFenceAssertErased(t, eraser, object)
}

func privacyExportWorkerStoragePrepare(t *testing.T, staging *os.Root, fixture privacyExportAssemblyTestFixture) *privacyExportPreparedArchive {
	t.Helper()
	index := 0
	prepared, err := preparePrivacyExportArchive(t.Context(), staging, fixture.spec.Snapshot, fixture.spec.MaximumBytes,
		func(_ context.Context, binding identity.PrivacyExportContributorBindingV1, _ uint64, sink io.Writer) (identity.PrivacyExportFragmentV1, error) {
			if index >= len(fixture.spec.Fragments) || fixture.spec.Fragments[index].ContributorID != binding.ContributorID {
				t.Fatal("preparation changed the captured contributor order")
			}
			fragment := fixture.spec.Fragments[index]
			content := fixture.contents[index]
			index++
			if _, err := sink.Write(content); err != nil {
				return identity.PrivacyExportFragmentV1{}, err
			}
			return fragment, nil
		})
	if err != nil || prepared == nil || prepared.archive != fixture.archive || index != len(fixture.spec.Fragments) {
		t.Fatal("prepare independently rendered canonical fixture:", err)
	}
	t.Cleanup(func() {
		if err := prepared.Close(); err != nil {
			t.Error("close private archive preparation:", err)
		}
	})
	return prepared
}

func privacyExportWorkerStorageAssertUnchanged(t *testing.T, store *privacyArchiveFileStore, object privacyArchiveObjectID, expected []byte, originalInfo os.FileInfo) {
	t.Helper()
	retained, err := store.root.ReadFile("object-" + string(object))
	if err != nil || !bytes.Equal(retained, expected) {
		t.Fatal("retry rewrote the retained ciphertext:", err)
	}
	info, err := store.root.Stat("object-" + string(object))
	if err != nil || !os.SameFile(info, originalInfo) {
		t.Fatal("retry replaced the original ciphertext inode:", err)
	}
	if _, err := store.root.Lstat("stage-" + string(object)); !os.IsNotExist(err) {
		t.Fatal("retry retained a named installation stage:", err)
	}
}

type privacyArchiveInstallObservingProvider struct {
	secretenvelope.KeyProvider
	beforeWrap   func()
	beforeUnwrap func()
}

func (p privacyArchiveInstallObservingProvider) GenerateDataKey(ctx context.Context, reference string, binding secretenvelope.Context) (secretenvelope.DataKey, error) {
	if p.beforeWrap != nil {
		p.beforeWrap()
	}
	return p.KeyProvider.GenerateDataKey(ctx, reference, binding)
}

func (p privacyArchiveInstallObservingProvider) DecryptDataKey(ctx context.Context, reference string, wrapped []byte, binding secretenvelope.Context) ([]byte, error) {
	if p.beforeUnwrap != nil {
		p.beforeUnwrap()
	}
	return p.KeyProvider.DecryptDataKey(ctx, reference, wrapped, binding)
}
