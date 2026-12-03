//go:build darwin || linux

package reference

import (
	"io"
	"os"
	"testing"
)

func TestPrivacyArchiveObjectFenceInstallsAndReplaysExactCiphertext(t *testing.T) {
	writer, observer, _ := privacyArchiveHoldFenceTestStores(t)
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	ciphertext := []byte("synthetic ciphertext accepted before erasure")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
	if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
		t.Fatal("install under open object fence:", err)
	}
	privacyArchiveFileStoreAssertObject(t, observer, object, receipt, ciphertext)
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if err := observer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
		t.Fatal("exact retry through independent handle:", err)
	}
	privacyArchiveFileStoreAssertObject(t, writer, object, receipt, ciphertext)
	if erased, err := observer.observeErasedWithWriteFence(t.Context(), object); erased || err != nil {
		t.Fatal("installed object was reported erased:", erased, err)
	}
}

func TestPrivacyArchiveObjectFenceRejectsLateWritersAfterErasure(t *testing.T) {
	for _, installed := range []bool{true, false} {
		name := "never installed"
		if installed {
			name = "previously installed"
		}
		t.Run(name, func(t *testing.T) {
			writer, eraser, directory := privacyArchiveHoldFenceTestStores(t)
			const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
			ciphertext := []byte("synthetic ciphertext cannot return after erasure")
			receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
			source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
			if installed {
				if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
					t.Fatal("install before erasure:", err)
				}
			}
			if err := writer.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, false); err != nil {
				t.Fatal("record current release:", err)
			}
			if err := eraser.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, object); err != nil {
				t.Fatal("close writing and erase across root handles:", err)
			}
			privacyArchiveErasureAssertAbsent(t, writer.root, object)
			privacyArchiveObjectFenceAssertErased(t, writer, object)
			for _, lateWriter := range []*privacyArchiveFileStore{writer, privacyArchiveHoldFenceTestOpen(t, directory)} {
				if _, err := source.Seek(0, io.SeekStart); err != nil {
					t.Fatal(err)
				}
				if err := lateWriter.putWithErasureFence(t.Context(), object, source, receipt); err == nil {
					t.Fatal("closed object admitted a later ciphertext writer")
				}
				privacyArchiveErasureAssertAbsent(t, lateWriter.root, object)
				privacyArchiveObjectFenceAssertErased(t, lateWriter, object)
			}
			if err := eraser.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, object); err != nil {
				t.Fatal("exact erasure retry lost durable closure:", err)
			}
			privacyArchiveObjectFenceAssertErased(t, privacyArchiveHoldFenceTestOpen(t, directory), object)
		})
	}
}

func TestPrivacyArchiveObjectFenceDoesNotTreatUnclosedAbsenceAsErasure(t *testing.T) {
	writer, observer, _ := privacyArchiveHoldFenceTestStores(t)
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	privacyArchiveErasureAssertAbsent(t, writer.root, object)
	if erased, err := observer.observeErasedWithWriteFence(t.Context(), object); erased {
		t.Fatal("bare absence without durable write denial was reported erased:", err)
	}
	ciphertext := []byte("synthetic ciphertext admitted after an absence observation")
	source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
		t.Fatal("absence observation closed an otherwise writable object:", err)
	}
	privacyArchiveFileStoreAssertObject(t, observer, object, receipt, ciphertext)
}

func TestPrivacyArchiveObjectFenceRejectsMalformedGateEvidence(t *testing.T) {
	writer, eraser, _ := privacyArchiveHoldFenceTestStores(t)
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	ciphertext := []byte("synthetic ciphertext retained on invalid fence evidence")
	source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	ctx := t.Context()
	if err := writer.putWithErasureFence(ctx, object, source, receipt); err != nil {
		t.Fatal("install before corrupting the fixture gate:", err)
	}
	if err := eraser.recordErasureHold(ctx, privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, false); err != nil {
		t.Fatal("record current release:", err)
	}
	gate, err := openPrivacyArchiveObjectGate(writer.root, object, false)
	if err != nil {
		t.Fatal("open installed fixture gate:", err)
	}
	_, writeErr := gate.WriteAt([]byte{0xff}, 0)
	if err := gate.Close(); writeErr != nil || err != nil {
		t.Fatal("set malformed fixture gate byte:", writeErr, err)
	}
	if err := eraser.putWithErasureFence(ctx, object, source, receipt); err == nil {
		t.Fatal("malformed gate admitted a write")
	}
	if erased, err := eraser.observeErasedWithWriteFence(ctx, object); erased || err == nil {
		t.Fatal("malformed gate was treated as durable evidence:", erased, err)
	}
	if err := eraser.eraseWithHoldFence(ctx, privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, object); err == nil {
		t.Fatal("malformed gate authorized deletion")
	}
	privacyArchiveFileStoreAssertObject(t, eraser, object, receipt, ciphertext)
}

func TestPrivacyArchiveObjectFenceRejectsNonregularSourceBeforeAdmission(t *testing.T) {
	writer, observer, _ := privacyArchiveHoldFenceTestStores(t)
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	directory, err := writer.root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = directory.Close() }()
	ciphertext := []byte("synthetic regular ciphertext after invalid input")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	if err := writer.putWithErasureFence(t.Context(), object, directory, receipt); err == nil {
		t.Fatal("directory source was admitted as ciphertext")
	}
	entries, err := directory.ReadDir(-1)
	if err != nil || len(entries) != 0 {
		t.Fatal("invalid source changed the empty archive root before admission:", len(entries), err)
	}
	privacyArchiveErasureAssertAbsent(t, writer.root, object)
	source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
	if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
		t.Fatal("invalid source prevented a later valid installation:", err)
	}
	privacyArchiveFileStoreAssertObject(t, observer, object, receipt, ciphertext)
}

func TestPrivacyArchiveObjectFenceSerializesWritersAndErasureAcrossHandles(t *testing.T) {
	writer, eraser, _ := privacyArchiveHoldFenceTestStores(t)
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	ciphertext := []byte("synthetic ciphertext under the active object order gate")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
	if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
		t.Fatal(err)
	}
	if err := writer.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, false); err != nil {
		t.Fatal(err)
	}
	guard, err := openPrivacyArchiveObjectGate(writer.root, object, true)
	if err != nil {
		t.Fatal("acquire actual object order gate:", err)
	}
	defer func() { _ = guard.Close() }()
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	if err := eraser.putWithErasureFence(t.Context(), object, source, receipt); err == nil {
		t.Fatal("independent writer bypassed the active object order gate")
	}
	if err := eraser.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, object); err == nil {
		t.Fatal("independent eraser bypassed the active object order gate")
	}
	privacyArchiveFileStoreAssertObject(t, eraser, object, receipt, ciphertext)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if err := eraser.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, object); err != nil {
		t.Fatal("erasure remained blocked after the object order gate closed:", err)
	}
	privacyArchiveErasureAssertAbsent(t, writer.root, object)
	privacyArchiveObjectFenceAssertErased(t, writer, object)
}

func privacyArchiveObjectFenceTestSource(t *testing.T, root *os.Root, ciphertext []byte) *os.File {
	t.Helper()
	source, err := root.OpenFile("synthetic-ciphertext-source", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal("create private ciphertext fixture:", err)
	}
	t.Cleanup(func() { _ = source.Close() })
	if _, err := source.Write(ciphertext); err != nil {
		t.Fatal("write private ciphertext fixture:", err)
	}
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	return source
}

func privacyArchiveObjectFenceAssertErased(t *testing.T, store *privacyArchiveFileStore, id privacyArchiveObjectID) {
	t.Helper()
	if erased, err := store.observeErasedWithWriteFence(t.Context(), id); !erased || err != nil {
		t.Fatal("durably closed absent object was not confirmed erased:", erased, err)
	}
}
