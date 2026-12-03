//go:build darwin || linux

package reference

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

const (
	privacyArchiveHoldFenceTenantA  = "AQEBAQEBAQEBAQEBAQEBAQ"
	privacyArchiveHoldFenceTenantB  = "AgICAgICAgICAgICAgICAg"
	privacyArchiveHoldFenceSubjectA = "AwMDAwMDAwMDAwMDAwMDAw"
	privacyArchiveHoldFenceSubjectB = "BAQEBAQEBAQEBAQEBAQEBA"
)

func TestPrivacyArchiveHoldFenceSerializesLocalHoldAndDeleteAcrossHandles(t *testing.T) {
	writer, eraser, _ := privacyArchiveHoldFenceTestStores(t)
	ctx := t.Context()
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	ciphertext := []byte("ciphertext under the active local guard")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	if err := writer.put(ctx, object, bytes.NewReader(ciphertext), receipt); err != nil {
		t.Fatal(err)
	}
	if err := writer.recordErasureHold(ctx, privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, false); err != nil {
		t.Fatal(err)
	}
	gate, err := writer.erasureHoldGate(ctx, privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := openPrivacyArchiveErasureLock(writer.root, gate)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close() }()
	if err := eraser.eraseWithHoldFence(ctx, privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, object); err == nil {
		t.Fatal("competing handle deleted under the active local guard")
	}
	if err := eraser.recordErasureHold(ctx, privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 8, true); err == nil {
		t.Fatal("a hold was acknowledged without serializing with local deletion")
	}
	privacyArchiveFileStoreAssertObject(t, eraser, object, receipt, ciphertext)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if err := eraser.recordErasureHold(ctx, privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 8, true); err != nil {
		t.Fatal("hold did not become available after the local guard closed", err)
	}
	if err := writer.eraseWithHoldFence(ctx, privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, object); err == nil {
		t.Fatal("a newly acknowledged hold did not fence the older attempt")
	}
	privacyArchiveFileStoreAssertObject(t, writer, object, receipt, ciphertext)
}

func TestPrivacyArchiveHoldFenceDenialsRetainExactCiphertext(t *testing.T) {
	for _, test := range []struct {
		name    string
		record  bool
		held    bool
		ctx     func(*testing.T) context.Context
		tenant  identity.TenantID
		subject identity.UserID
		version uint64
		object  privacyArchiveObjectID
	}{
		{name: "missing hold state", tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, version: 7, object: "AQEBAQEBAQEBAQEBAQEBAQ"},
		{name: "held exact version", record: true, held: true, tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, version: 7, object: "AQEBAQEBAQEBAQEBAQEBAQ"},
		{name: "stale release version", record: true, tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, version: 6, object: "AQEBAQEBAQEBAQEBAQEBAQ"},
		{name: "future release version", record: true, tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, version: 8, object: "AQEBAQEBAQEBAQEBAQEBAQ"},
		{name: "zero version", record: true, tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, object: "AQEBAQEBAQEBAQEBAQEBAQ"},
		{name: "empty tenant", record: true, subject: privacyArchiveHoldFenceSubjectA, version: 7, object: "AQEBAQEBAQEBAQEBAQEBAQ"},
		{name: "empty subject", record: true, tenant: privacyArchiveHoldFenceTenantA, version: 7, object: "AQEBAQEBAQEBAQEBAQEBAQ"},
		{name: "invalid object", record: true, tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, version: 7, object: "../outside"},
		{name: "nil context", record: true, ctx: func(*testing.T) context.Context { return nil }, tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, version: 7, object: "AQEBAQEBAQEBAQEBAQEBAQ"},
		{name: "cancelled context", record: true, ctx: func(t *testing.T) context.Context {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			return ctx
		}, tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, version: 7, object: "AQEBAQEBAQEBAQEBAQEBAQ"},
	} {
		t.Run(test.name, func(t *testing.T) {
			writer, eraser, _ := privacyArchiveHoldFenceTestStores(t)
			object := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
			ciphertext := []byte{0, 0xff, 0x80, 'p', 'r', 'i', 'v', 'a', 't', 'e', '\n'}
			receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
			if err := writer.put(t.Context(), object, bytes.NewReader(ciphertext), receipt); err != nil {
				t.Fatal("retain ciphertext before fence decision:", err)
			}
			if test.record {
				if err := writer.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, test.held); err != nil {
					t.Fatal("record current hold state:", err)
				}
			}
			ctx := t.Context()
			if test.ctx != nil {
				ctx = test.ctx(t)
			}
			err := eraser.eraseWithHoldFence(ctx, test.tenant, test.subject, test.version, test.object)
			if err == nil {
				t.Fatal("erasure without the exact current unheld version was accepted")
			}
			if ctx != nil && ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
				t.Fatal("cancelled erasure lost its cancellation error:", err)
			}
			privacyArchiveFileStoreAssertObject(t, writer, object, receipt, ciphertext)
			privacyArchiveFileStoreAssertObject(t, eraser, object, receipt, ciphertext)
		})
	}
}

func TestPrivacyArchiveHoldFenceRejectsInvalidUpdatesWithoutReleasingHeldBytes(t *testing.T) {
	for _, test := range []struct {
		name    string
		ctx     func(*testing.T) context.Context
		tenant  identity.TenantID
		subject identity.UserID
		version uint64
	}{
		{name: "empty tenant", subject: privacyArchiveHoldFenceSubjectA, version: 8},
		{name: "wrong-width tenant", tenant: "AQEBAQEBAQEBAQEBAQEBA", subject: privacyArchiveHoldFenceSubjectA, version: 8},
		{name: "empty subject", tenant: privacyArchiveHoldFenceTenantA, version: 8},
		{name: "noncanonical subject", tenant: privacyArchiveHoldFenceTenantA, subject: "AwMDAwMDAwMDAwMDAwMDAx", version: 8},
		{name: "zero version", tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA},
		{name: "nil context", ctx: func(*testing.T) context.Context { return nil }, tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, version: 8},
		{name: "cancelled context", ctx: func(t *testing.T) context.Context {
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			return ctx
		}, tenant: privacyArchiveHoldFenceTenantA, subject: privacyArchiveHoldFenceSubjectA, version: 8},
	} {
		t.Run(test.name, func(t *testing.T) {
			writer, eraser, directory := privacyArchiveHoldFenceTestStores(t)
			object := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
			ciphertext := []byte("literal held ciphertext")
			receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
			if err := writer.put(t.Context(), object, bytes.NewReader(ciphertext), receipt); err != nil {
				t.Fatal(err)
			}
			if err := writer.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 7, true); err != nil {
				t.Fatal("record held state:", err)
			}
			ctx := t.Context()
			if test.ctx != nil {
				ctx = test.ctx(t)
			}
			err := eraser.recordErasureHold(ctx, test.tenant, test.subject, test.version, false)
			if err == nil {
				t.Fatal("invalid release update was accepted")
			}
			if ctx != nil && ctx.Err() != nil && !errors.Is(err, ctx.Err()) {
				t.Fatal("cancelled update lost its cancellation error:", err)
			}
			reopened := privacyArchiveHoldFenceTestOpen(t, directory)
			for _, version := range []uint64{7, 8} {
				if err := reopened.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, version, object); err == nil {
					t.Fatal("invalid update released held ciphertext at version:", version)
				}
				privacyArchiveFileStoreAssertObject(t, reopened, object, receipt, ciphertext)
			}
		})
	}
}

func TestPrivacyArchiveHoldFencePersistsMonotonicStateAcrossIndependentHandles(t *testing.T) {
	writer, eraser, directory := privacyArchiveHoldFenceTestStores(t)
	object := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	ciphertext := []byte("literal ciphertext retained until exact release")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	if err := writer.put(t.Context(), object, bytes.NewReader(ciphertext), receipt); err != nil {
		t.Fatal(err)
	}
	if err := writer.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 11, true); err != nil {
		t.Fatal("record held state:", err)
	}
	if err := eraser.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 11, true); err != nil {
		t.Fatal("exact held-state retry from another handle failed:", err)
	}
	for _, update := range []struct {
		version uint64
		held    bool
	}{{11, false}, {10, false}, {10, true}} {
		if err := eraser.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, update.version, update.held); err == nil {
			t.Fatal("conflicting or older update replaced held state:", update)
		}
	}
	reopened := privacyArchiveHoldFenceTestOpen(t, directory)
	if err := reopened.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 11, object); err == nil {
		t.Fatal("fresh handle forgot the persisted hold")
	}
	privacyArchiveFileStoreAssertObject(t, reopened, object, receipt, ciphertext)
	if err := eraser.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 12, false); err != nil {
		t.Fatal("later release did not advance held state:", err)
	}
	released := privacyArchiveHoldFenceTestOpen(t, directory)
	if err := released.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 12, false); err != nil {
		t.Fatal("exact persisted release retry failed:", err)
	}
	for _, update := range []struct {
		version uint64
		held    bool
	}{{12, true}, {11, true}, {11, false}} {
		if err := writer.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, update.version, update.held); err == nil {
			t.Fatal("conflicting or older update replaced release state:", update)
		}
	}
	for _, version := range []uint64{11, 13} {
		if err := writer.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, version, object); err == nil {
			t.Fatal("noncurrent release version permitted erasure:", version)
		}
		privacyArchiveFileStoreAssertObject(t, released, object, receipt, ciphertext)
	}
	if err := released.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 12, object); err != nil {
		t.Fatal("exact persisted unheld version could not erase:", err)
	}
	if erased, err := writer.observeErased(t.Context(), object); err != nil || !erased {
		t.Fatal("exact release did not establish local absence:", erased, err)
	}
	if err := writer.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 12, object); err != nil {
		t.Fatal("exact release could not acknowledge already absent ciphertext:", err)
	}
	if err := writer.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 11, object); err == nil {
		t.Fatal("already absent ciphertext bypassed the current version fence")
	}
}

func TestPrivacyArchiveHoldFenceKeepsAdjacentTenantAndSubjectScopesIndependent(t *testing.T) {
	writer, eraser, _ := privacyArchiveHoldFenceTestStores(t)
	scopes := []struct {
		tenant  identity.TenantID
		subject identity.UserID
		object  privacyArchiveObjectID
		held    bool
	}{
		{privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, "AQEBAQEBAQEBAQEBAQEBAQ", false},
		{privacyArchiveHoldFenceTenantB, privacyArchiveHoldFenceSubjectA, "AgICAgICAgICAgICAgICAg", true},
		{privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectB, "AwMDAwMDAwMDAwMDAwMDAw", true},
	}
	ciphertext := []byte("literal independently fenced ciphertext")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	for _, scope := range scopes {
		if err := writer.put(t.Context(), scope.object, bytes.NewReader(ciphertext), receipt); err != nil {
			t.Fatal(err)
		}
		if err := writer.recordErasureHold(t.Context(), scope.tenant, scope.subject, 4, scope.held); err != nil {
			t.Fatal("record independent scope:", err)
		}
	}
	if err := eraser.eraseWithHoldFence(t.Context(), scopes[0].tenant, scopes[0].subject, 4, scopes[0].object); err != nil {
		t.Fatal("unheld scope could not erase:", err)
	}
	for _, scope := range scopes[1:] {
		if err := eraser.eraseWithHoldFence(t.Context(), scope.tenant, scope.subject, 4, scope.object); err == nil {
			t.Fatal("another scope's release removed held ciphertext")
		}
		privacyArchiveFileStoreAssertObject(t, writer, scope.object, receipt, ciphertext)
	}
	if err := eraser.recordErasureHold(t.Context(), scopes[1].tenant, scopes[1].subject, 5, false); err != nil {
		t.Fatal(err)
	}
	if err := writer.eraseWithHoldFence(t.Context(), scopes[1].tenant, scopes[1].subject, 5, scopes[1].object); err != nil {
		t.Fatal("released adjacent tenant could not erase:", err)
	}
	if err := writer.eraseWithHoldFence(t.Context(), scopes[2].tenant, scopes[2].subject, 4, scopes[2].object); err == nil {
		t.Fatal("adjacent tenant release also released another subject")
	}
	privacyArchiveFileStoreAssertObject(t, eraser, scopes[2].object, receipt, ciphertext)
}

func TestPrivacyArchiveHoldFenceStateDoesNotEscapeItsOwnedRoot(t *testing.T) {
	first, _, _ := privacyArchiveHoldFenceTestStores(t)
	second, secondEraser, _ := privacyArchiveHoldFenceTestStores(t)
	object := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	ciphertext := []byte("literal ciphertext in another isolated root")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	if err := first.recordErasureHold(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 9, false); err != nil {
		t.Fatal(err)
	}
	if err := second.put(t.Context(), object, bytes.NewReader(ciphertext), receipt); err != nil {
		t.Fatal(err)
	}
	if err := secondEraser.eraseWithHoldFence(t.Context(), privacyArchiveHoldFenceTenantA, privacyArchiveHoldFenceSubjectA, 9, object); err == nil {
		t.Fatal("a release from another root permitted local erasure")
	}
	privacyArchiveFileStoreAssertObject(t, second, object, receipt, ciphertext)
}

func privacyArchiveHoldFenceTestStores(t *testing.T) (*privacyArchiveFileStore, *privacyArchiveFileStore, string) {
	t.Helper()
	root, directory := privacyArchiveFileStoreTestRoot(t)
	first, err := newPrivacyArchiveFileStore(root, nil)
	if err != nil {
		t.Fatal("open first private fence store:", err)
	}
	return first, privacyArchiveHoldFenceTestOpen(t, directory), directory
}

func privacyArchiveHoldFenceTestOpen(t *testing.T, directory string) *privacyArchiveFileStore {
	t.Helper()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal("open independent private root handle:", err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error("close independent private root handle:", err)
		}
	})
	store, err := newPrivacyArchiveFileStore(root, nil)
	if err != nil {
		t.Fatal("open independent private fence store:", err)
	}
	return store
}
