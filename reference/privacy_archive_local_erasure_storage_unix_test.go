//go:build darwin || linux

package reference

import (
	"context"
	"errors"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestLocalPrivacyArchiveErasureStorageDeletesReleasedObjectDurably(t *testing.T) {
	writer, eraser, directory := privacyArchiveHoldFenceTestStores(t)
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	const nearby privacyArchiveObjectID = "AgICAgICAgICAgICAgICAg"
	ciphertext := []byte("synthetic ciphertext retained until exact committed release")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
	for _, id := range []privacyArchiveObjectID{object, nearby} {
		if err := writer.putWithErasureFence(t.Context(), id, source, receipt); err != nil {
			t.Fatal("install independently reserved fixture object:", err)
		}
	}
	storage := &localPrivacyArchiveErasureStorage{archives: eraser}
	fence := localPrivacyArchiveErasureTestRelease(t, writer)
	if err := storage.requireRelease(t.Context(), fence.TenantID, fence.SubjectID, fence.LegalHoldVersion); err != nil {
		t.Fatal("exact released subject was not admitted:", err)
	}
	if err := storage.DeleteObject(t.Context(), fence, kernel.PrivacyExportWorkerObjectID(object)); err != nil {
		t.Fatal("erase exact released reservation:", err)
	}
	privacyArchiveErasureAssertAbsent(t, writer.root, object)
	privacyArchiveFileStoreAssertObject(t, writer, nearby, receipt, ciphertext)

	reopened := privacyArchiveHoldFenceTestOpen(t, directory)
	reopenedStorage := &localPrivacyArchiveErasureStorage{archives: reopened}
	if absent, err := reopenedStorage.ObserveObjectAbsence(t.Context(), kernel.PrivacyExportWorkerObjectID(object)); !absent || err != nil {
		t.Fatal("independent root reopen lost durable erasure evidence:", absent, err)
	}
	if err := reopened.putWithErasureFence(t.Context(), object, source, receipt); err == nil {
		t.Fatal("reopened root allowed erased ciphertext to return")
	}
	privacyArchiveErasureAssertAbsent(t, reopened.root, object)
	privacyArchiveFileStoreAssertObject(t, reopened, nearby, receipt, ciphertext)
	if err := reopenedStorage.DeleteObject(t.Context(), fence, kernel.PrivacyExportWorkerObjectID(object)); err != nil {
		t.Fatal("exact released retry lost durable erasure acknowledgement:", err)
	}

	otherRoot, _, _ := privacyArchiveHoldFenceTestStores(t)
	otherStorage := &localPrivacyArchiveErasureStorage{archives: otherRoot}
	if err := otherStorage.DeleteObject(t.Context(), fence, kernel.PrivacyExportWorkerObjectID(object)); err == nil {
		t.Fatal("another root borrowed the first root's release")
	}
	if absent, err := otherStorage.ObserveObjectAbsence(t.Context(), kernel.PrivacyExportWorkerObjectID(object)); absent {
		t.Fatal("another root borrowed the first root's absence evidence:", err)
	}
}

func TestLocalPrivacyArchiveErasureStorageDeniesNonreleasedScope(t *testing.T) {
	for _, name := range []string{"new root", "held", "stale version", "future version", "other tenant", "other subject", "malformed state"} {
		t.Run(name, func(t *testing.T) {
			writer, eraser, _ := privacyArchiveHoldFenceTestStores(t)
			const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
			ciphertext := []byte("synthetic ciphertext survives a denied storage release")
			receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
			source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
			if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
				t.Fatal(err)
			}
			fence := kernel.PrivacyExportErasureFence{
				TenantID: privacyArchiveHoldFenceTenantA, SubjectID: privacyArchiveHoldFenceSubjectA, LegalHoldVersion: 3,
			}
			if name != "new root" {
				if err := writer.advanceErasureHold(t.Context(), fence.TenantID, fence.SubjectID, 1, true); err != nil {
					t.Fatal("place fixture hold:", err)
				}
				if name != "held" {
					fence = localPrivacyArchiveErasureTestRelease(t, writer)
				}
			}
			switch name {
			case "held", "stale version":
				fence.LegalHoldVersion = 2
			case "future version":
				fence.LegalHoldVersion = 4
			case "other tenant":
				fence.TenantID = privacyArchiveHoldFenceTenantB
			case "other subject":
				fence.SubjectID = privacyArchiveHoldFenceSubjectB
			case "malformed state":
				gate, err := writer.erasureHoldGate(t.Context(), fence.TenantID, fence.SubjectID, fence.LegalHoldVersion)
				if err != nil {
					t.Fatal(err)
				}
				state, err := writer.root.OpenFile(gate+".state", os.O_WRONLY|os.O_TRUNC, 0)
				if err != nil {
					t.Fatal("open isolated fixture state:", err)
				}
				_, writeErr := state.Write([]byte{0xff})
				if closeErr := state.Close(); writeErr != nil || closeErr != nil {
					t.Fatal("set malformed isolated fixture state:", writeErr, closeErr)
				}
			}
			storage := &localPrivacyArchiveErasureStorage{archives: eraser}
			if err := storage.requireRelease(t.Context(), fence.TenantID, fence.SubjectID, fence.LegalHoldVersion); err == nil {
				t.Fatal("nonreleased scope admitted primary erasure")
			}
			if err := storage.DeleteObject(t.Context(), fence, kernel.PrivacyExportWorkerObjectID(object)); err == nil {
				t.Fatal("nonreleased scope deleted ciphertext")
			}
			if absent, err := storage.ObserveObjectAbsence(t.Context(), kernel.PrivacyExportWorkerObjectID(object)); absent || err != nil {
				t.Fatal("retained ciphertext was reported absent:", absent, err)
			}
			privacyArchiveFileStoreAssertObject(t, writer, object, receipt, ciphertext)
			privacyArchiveFileStoreAssertObject(t, eraser, object, receipt, ciphertext)
			if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
				t.Fatal("denied release changed the open object fence:", err)
			}
		})
	}
}

func TestLocalPrivacyArchiveErasureStorageRechecksReleaseAtDeletion(t *testing.T) {
	writer, eraser, _ := privacyArchiveHoldFenceTestStores(t)
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	ciphertext := []byte("synthetic ciphertext protected by a newly placed hold")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
	if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
		t.Fatal(err)
	}
	fence := localPrivacyArchiveErasureTestRelease(t, writer)
	storage := &localPrivacyArchiveErasureStorage{archives: eraser}
	if err := storage.requireRelease(t.Context(), fence.TenantID, fence.SubjectID, fence.LegalHoldVersion); err != nil {
		t.Fatal(err)
	}
	if err := writer.advanceErasureHold(t.Context(), fence.TenantID, fence.SubjectID, fence.LegalHoldVersion, true); err != nil {
		t.Fatal("place newer fixture hold:", err)
	}
	if err := storage.DeleteObject(t.Context(), fence, kernel.PrivacyExportWorkerObjectID(object)); err == nil {
		t.Fatal("earlier release check bypassed the newly placed hold")
	}
	privacyArchiveFileStoreAssertObject(t, eraser, object, receipt, ciphertext)
}

func TestLocalPrivacyArchiveErasureStorageReleaseCheckSharesSubjectLock(t *testing.T) {
	writer, eraser, _ := privacyArchiveHoldFenceTestStores(t)
	fence := localPrivacyArchiveErasureTestRelease(t, writer)
	gate, err := writer.erasureHoldGate(t.Context(), fence.TenantID, fence.SubjectID, fence.LegalHoldVersion)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := openPrivacyArchiveErasureLock(writer.root, gate)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close() }()
	storage := &localPrivacyArchiveErasureStorage{archives: eraser}
	if err := storage.requireRelease(t.Context(), fence.TenantID, fence.SubjectID, fence.LegalHoldVersion); err == nil {
		t.Fatal("release admission bypassed the active subject lock")
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if err := storage.requireRelease(t.Context(), fence.TenantID, fence.SubjectID, fence.LegalHoldVersion); err != nil {
		t.Fatal("release remained unavailable after subject lock closed:", err)
	}
}

func TestLocalPrivacyArchiveErasureStorageObservationDoesNotCloseAbsentReservation(t *testing.T) {
	for _, openGate := range []bool{false, true} {
		name := "missing write fence"
		if openGate {
			name = "open write fence"
		}
		t.Run(name, func(t *testing.T) {
			writer, observer, _ := privacyArchiveHoldFenceTestStores(t)
			const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
			if openGate {
				gate, err := openPrivacyArchiveObjectGate(writer.root, object, true)
				if err != nil {
					t.Fatal(err)
				}
				if err := gate.Close(); err != nil {
					t.Fatal(err)
				}
			}
			storage := &localPrivacyArchiveErasureStorage{archives: observer}
			if absent, err := storage.ObserveObjectAbsence(t.Context(), kernel.PrivacyExportWorkerObjectID(object)); absent || err != nil {
				t.Fatal("unclosed absence became erasure evidence:", absent, err)
			}
			info, err := writer.root.Lstat("archive-write-v1-" + string(object))
			if openGate && (err != nil || info.Size() != 0) {
				t.Fatal("observation changed the open fixture write fence:", err)
			}
			if !openGate && !errors.Is(err, os.ErrNotExist) {
				t.Fatal("observation created a missing fixture write fence:", err)
			}
			ciphertext := []byte("synthetic ciphertext writable after read-only absence observation")
			receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
			source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
			if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
				t.Fatal("observation disabled a writable reservation:", err)
			}
			privacyArchiveFileStoreAssertObject(t, observer, object, receipt, ciphertext)
		})
	}
}

func TestLocalPrivacyArchiveErasureStorageRejectsInvalidInputs(t *testing.T) {
	writer, _, _ := privacyArchiveHoldFenceTestStores(t)
	fence := localPrivacyArchiveErasureTestRelease(t, writer)
	storage := &localPrivacyArchiveErasureStorage{archives: writer}
	const object kernel.PrivacyExportWorkerObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	for _, invalid := range []*localPrivacyArchiveErasureStorage{nil, {}, {archives: &privacyArchiveFileStore{}}} {
		if err := invalid.requireRelease(t.Context(), fence.TenantID, fence.SubjectID, fence.LegalHoldVersion); err == nil {
			t.Fatal("invalid storage admitted a release")
		}
		if err := invalid.DeleteObject(t.Context(), fence, object); err == nil {
			t.Fatal("invalid storage acknowledged a delete")
		}
		if absent, err := invalid.ObserveObjectAbsence(t.Context(), object); absent || err == nil {
			t.Fatal("invalid storage acknowledged absence:", absent, err)
		}
	}
	for _, ctx := range []context.Context{nil, localPrivacyArchiveErasureTestCancelled(t)} {
		if err := storage.requireRelease(ctx, fence.TenantID, fence.SubjectID, fence.LegalHoldVersion); err == nil {
			t.Fatal("invalid context admitted a release")
		}
		if err := storage.DeleteObject(ctx, fence, object); err == nil {
			t.Fatal("invalid context acknowledged a delete")
		}
		if absent, err := storage.ObserveObjectAbsence(ctx, object); absent || err == nil {
			t.Fatal("invalid context acknowledged absence:", absent, err)
		}
	}
	for _, invalid := range []kernel.PrivacyExportErasureFence{
		{SubjectID: fence.SubjectID, LegalHoldVersion: fence.LegalHoldVersion},
		{TenantID: fence.TenantID, LegalHoldVersion: fence.LegalHoldVersion},
		{TenantID: fence.TenantID, SubjectID: fence.SubjectID},
	} {
		if err := storage.requireRelease(t.Context(), invalid.TenantID, invalid.SubjectID, invalid.LegalHoldVersion); err == nil {
			t.Fatal("invalid scope admitted a release")
		}
		if err := storage.DeleteObject(t.Context(), invalid, object); err == nil {
			t.Fatal("invalid scope acknowledged a delete")
		}
	}
	for _, invalid := range []kernel.PrivacyExportWorkerObjectID{"", "invalid"} {
		if err := storage.DeleteObject(t.Context(), fence, invalid); err == nil {
			t.Fatal("invalid reservation acknowledged a delete")
		}
		if absent, err := storage.ObserveObjectAbsence(t.Context(), invalid); absent || err == nil {
			t.Fatal("invalid reservation acknowledged absence:", absent, err)
		}
	}
}

func localPrivacyArchiveErasureTestRelease(t *testing.T, archives *privacyArchiveFileStore) kernel.PrivacyExportErasureFence {
	t.Helper()
	const tenant identity.TenantID = privacyArchiveHoldFenceTenantA
	const subject identity.UserID = privacyArchiveHoldFenceSubjectA
	if err := archives.advanceErasureHold(t.Context(), tenant, subject, 1, true); err != nil {
		t.Fatal("place fixture hold:", err)
	}
	if err := archives.advanceErasureHold(t.Context(), tenant, subject, 2, false); err != nil {
		t.Fatal("release fixture hold:", err)
	}
	return kernel.PrivacyExportErasureFence{TenantID: tenant, SubjectID: subject, LegalHoldVersion: 3}
}

func localPrivacyArchiveErasureTestCancelled(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	return ctx
}
