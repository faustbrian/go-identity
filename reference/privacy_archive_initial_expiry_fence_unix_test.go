//go:build darwin || linux

package reference

import (
	"context"
	"errors"
	"os"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyArchiveInitialExpiryFenceInstallsOnlyInitialUnheldState(t *testing.T) {
	writer, other, directory := privacyArchiveHoldFenceTestStores(t)
	tenant := identity.TenantID(privacyArchiveHoldFenceTenantA)
	subject := identity.UserID(privacyArchiveHoldFenceSubjectA)
	const object privacyArchiveObjectID = "AQEBAQEBAQEBAQEBAQEBAQ"
	ciphertext := []byte("synthetic archive retained during initial fence installation")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	source := privacyArchiveObjectFenceTestSource(t, writer.root, ciphertext)
	if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
		t.Fatal("install private synthetic archive:", err)
	}
	storage := &localPrivacyArchiveErasureStorage{archives: other}
	if err := storage.requireRelease(t.Context(), tenant, subject, 1); err == nil {
		t.Fatal("missing state admitted the initial release before initialization")
	}
	if err := storage.initializeInitialUnheld(t.Context(), tenant, subject); err != nil {
		t.Fatal("initialize the exact initial unheld fence:", err)
	}
	gate, err := writer.erasureHoldGate(t.Context(), tenant, subject, 1)
	if err != nil {
		t.Fatal(err)
	}
	info, err := writer.root.Stat(gate + ".state")
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() != privacyArchiveHoldStateSize {
		t.Fatal("initial state did not retain the private durable state format:", info, err)
	}
	for _, archives := range []*privacyArchiveFileStore{writer, other, privacyArchiveHoldFenceTestOpen(t, directory)} {
		storage := &localPrivacyArchiveErasureStorage{archives: archives}
		if err := storage.initializeInitialUnheld(t.Context(), tenant, subject); err != nil {
			t.Fatal("exact initial retry across independent handles:", err)
		}
		if err := storage.requireRelease(t.Context(), tenant, subject, 1); err != nil {
			t.Fatal("initial fence was not durably readable:", err)
		}
		state, err := readPrivacyArchiveHoldState(archives.root, gate)
		if err != nil || state != (privacyArchiveHoldState{version: 1}) {
			t.Fatal("initial retry changed the exact initial state:", state, err)
		}
		privacyArchiveFileStoreAssertObject(t, archives, object, receipt, ciphertext)
	}
	if err := writer.putWithErasureFence(t.Context(), object, source, receipt); err != nil {
		t.Fatal("initialization closed the object's write fence:", err)
	}
	separate, _, _ := privacyArchiveHoldFenceTestStores(t)
	if err := (&localPrivacyArchiveErasureStorage{archives: separate}).requireRelease(t.Context(), tenant, subject, 1); err == nil {
		t.Fatal("a separate root borrowed the initialized root's state")
	}
}

func TestPrivacyArchiveInitialExpiryFencePreservesHeldAndLaterReleasedStates(t *testing.T) {
	for _, test := range []struct {
		name    string
		current privacyArchiveHoldState
	}{
		{name: "held initial version", current: privacyArchiveHoldState{version: 1, held: true}},
		{name: "newer placed hold", current: privacyArchiveHoldState{version: 2, held: true}},
		{name: "later released hold", current: privacyArchiveHoldState{version: 3}},
	} {
		t.Run(test.name, func(t *testing.T) {
			current := test.current
			writer, other, directory := privacyArchiveHoldFenceTestStores(t)
			tenant := identity.TenantID(privacyArchiveHoldFenceTenantA)
			subject := identity.UserID(privacyArchiveHoldFenceSubjectA)
			if current.version == 1 {
				if err := writer.recordErasureHold(t.Context(), tenant, subject, 1, true); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := writer.advanceErasureHold(t.Context(), tenant, subject, 1, true); err != nil {
					t.Fatal("place the newer hold:", err)
				}
				if !current.held {
					if err := writer.advanceErasureHold(t.Context(), tenant, subject, 2, false); err != nil {
						t.Fatal("release the newer hold:", err)
					}
				}
			}
			for _, archives := range []*privacyArchiveFileStore{other, privacyArchiveHoldFenceTestOpen(t, directory)} {
				storage := &localPrivacyArchiveErasureStorage{archives: archives}
				if err := storage.initializeInitialUnheld(t.Context(), tenant, subject); !errors.Is(err, errPrivacyArchiveHoldFence) {
					t.Fatal("initialization replaced a noninitial state:", err)
				}
				gate, err := writer.erasureHoldGate(t.Context(), tenant, subject, 1)
				if err != nil {
					t.Fatal(err)
				}
				state, err := readPrivacyArchiveHoldState(archives.root, gate)
				if err != nil || state != current {
					t.Fatal("denied initialization changed the durable state:", state, err)
				}
			}
		})
	}
}

func TestPrivacyArchiveInitialExpiryFencePreservesMalformedState(t *testing.T) {
	writer, other, _ := privacyArchiveHoldFenceTestStores(t)
	tenant := identity.TenantID(privacyArchiveHoldFenceTenantA)
	subject := identity.UserID(privacyArchiveHoldFenceSubjectA)
	gate, err := writer.erasureHoldGate(t.Context(), tenant, subject, 1)
	if err != nil {
		t.Fatal(err)
	}
	file, err := writer.root.OpenFile(gate+".state", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write([]byte{0xff})
	if closeErr := file.Close(); writeErr != nil || closeErr != nil {
		t.Fatal("install isolated malformed state:", writeErr, closeErr)
	}
	if err := (&localPrivacyArchiveErasureStorage{archives: other}).initializeInitialUnheld(t.Context(), tenant, subject); !errors.Is(err, errPrivacyArchiveHoldFence) {
		t.Fatal("malformed state was replaced:", err)
	}
	retained, err := writer.root.ReadFile(gate + ".state")
	if err != nil || len(retained) != 1 || retained[0] != 0xff {
		t.Fatal("denied initialization modified malformed state:", retained, err)
	}
}

func TestPrivacyArchiveInitialExpiryFenceRetryRequiresDurableAcknowledgement(t *testing.T) {
	writer, other, _ := privacyArchiveHoldFenceTestStores(t)
	tenant := identity.TenantID(privacyArchiveHoldFenceTenantA)
	subject := identity.UserID(privacyArchiveHoldFenceSubjectA)
	storage := &localPrivacyArchiveErasureStorage{archives: other}
	if err := storage.initializeInitialUnheld(t.Context(), tenant, subject); err != nil {
		t.Fatal(err)
	}
	other.syncDirectory = func(*os.Root) error { return errors.New("synthetic directory sync acknowledgement failure") }
	if err := storage.initializeInitialUnheld(t.Context(), tenant, subject); !errors.Is(err, errPrivacyArchiveStoreOutcomeUnknown) {
		t.Fatal("exact retry succeeded without durable acknowledgement:", err)
	}
	gate, err := writer.erasureHoldGate(t.Context(), tenant, subject, 1)
	if err != nil {
		t.Fatal(err)
	}
	state, err := readPrivacyArchiveHoldState(writer.root, gate)
	if err != nil || state != (privacyArchiveHoldState{version: 1}) {
		t.Fatal("failed acknowledgement changed the installed initial state:", state, err)
	}
	other.syncDirectory = syncPrivacyArchiveDirectory
	if err := storage.initializeInitialUnheld(t.Context(), tenant, subject); err != nil {
		t.Fatal("retry could not recover durable acknowledgement:", err)
	}
}

func TestPrivacyArchiveInitialExpiryFenceSharesTheSubjectLock(t *testing.T) {
	writer, other, _ := privacyArchiveHoldFenceTestStores(t)
	tenant := identity.TenantID(privacyArchiveHoldFenceTenantA)
	subject := identity.UserID(privacyArchiveHoldFenceSubjectA)
	gate, err := writer.erasureHoldGate(t.Context(), tenant, subject, 1)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := openPrivacyArchiveErasureLock(writer.root, gate)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = guard.Close() }()
	storage := &localPrivacyArchiveErasureStorage{archives: other}
	if err := storage.initializeInitialUnheld(t.Context(), tenant, subject); !errors.Is(err, errPrivacyArchiveHoldFence) {
		t.Fatal("initialization bypassed the shared subject lock:", err)
	}
	if _, err := readPrivacyArchiveHoldState(writer.root, gate); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("competing initialization installed state:", err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if err := storage.initializeInitialUnheld(t.Context(), tenant, subject); err != nil {
		t.Fatal("initialization stayed unavailable after releasing the guard:", err)
	}
}

func TestPrivacyArchiveInitialExpiryFenceRejectsInvalidScopeAndCancellation(t *testing.T) {
	writer, other, _ := privacyArchiveHoldFenceTestStores(t)
	tenant := identity.TenantID(privacyArchiveHoldFenceTenantA)
	subject := identity.UserID(privacyArchiveHoldFenceSubjectA)
	storage := &localPrivacyArchiveErasureStorage{archives: other}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, test := range []struct {
		name    string
		ctx     context.Context
		tenant  identity.TenantID
		subject identity.UserID
	}{
		{name: "missing tenant", ctx: t.Context(), subject: subject},
		{name: "missing subject", ctx: t.Context(), tenant: tenant},
		{name: "nil context", tenant: tenant, subject: subject},
		{name: "canceled context", ctx: canceled, tenant: tenant, subject: subject},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := storage.initializeInitialUnheld(test.ctx, test.tenant, test.subject)
			if err == nil {
				t.Fatal("invalid initialization was accepted")
			}
			if test.ctx != nil && test.ctx.Err() != nil && !errors.Is(err, test.ctx.Err()) {
				t.Fatal("cancellation was lost:", err)
			}
		})
	}
	gate, err := writer.erasureHoldGate(t.Context(), tenant, subject, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readPrivacyArchiveHoldState(writer.root, gate); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid initialization created state:", err)
	}
}
