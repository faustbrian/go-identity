package reference

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivacyArchiveFileStoreEraseRemovesOnlyTheExactReservedNames(t *testing.T) {
	for _, names := range [][]string{{"stage-", "object-"}, {"stage-"}, {"object-"}, nil} {
		t.Run(strings.Join(names, "+"), func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
			other := privacyArchiveObjectID("AgICAgICAgICAgICAgICAg")
			for _, prefix := range names {
				// Failed writes may leave an empty or partial staging file without a receipt.
				content := []byte(nil)
				if prefix == "object-" {
					content = []byte("retained ciphertext")
				}
				privacyArchiveErasureWrite(t, directory, prefix+string(id), content, 0o600)
			}
			for _, prefix := range []string{"stage-", "object-"} {
				privacyArchiveErasureWrite(t, directory, prefix+string(other), []byte("other reservation"), 0o600)
			}
			syncs := 0
			store, err := newPrivacyArchiveFileStore(root, func(root *os.Root) error {
				syncs++
				return syncPrivacyArchiveDirectory(root)
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := store.erase(t.Context(), id); err != nil {
				t.Fatal("erase exact reservation:", err)
			}
			privacyArchiveErasureAssertAbsent(t, root, id)
			if syncs != 1 {
				t.Fatal("erasure acknowledged without one directory sync:", syncs)
			}
			for _, prefix := range []string{"stage-", "object-"} {
				got, err := root.ReadFile(prefix + string(other))
				if err != nil || !bytes.Equal(got, []byte("other reservation")) {
					t.Fatal("erasure touched another reservation:", err)
				}
			}
			if err := store.erase(t.Context(), id); err != nil {
				t.Fatal("same never-reused reservation could not be acknowledged again:", err)
			}
		})
	}
}

func TestPrivacyArchiveFileStoreObserveErasedRequiresBothNamesAbsentAndSynced(t *testing.T) {
	for _, prefix := range []string{"stage-", "object-", ""} {
		t.Run(prefix, func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
			if prefix != "" {
				privacyArchiveErasureWrite(t, directory, prefix+string(id), []byte("partial"), 0o600)
			}
			synced := false
			store, err := newPrivacyArchiveFileStore(root, func(root *os.Root) error {
				synced = true
				return syncPrivacyArchiveDirectory(root)
			})
			if err != nil {
				t.Fatal(err)
			}
			erased, err := store.observeErased(t.Context(), id)
			if err != nil || erased != (prefix == "") {
				t.Fatal("status did not reflect both reserved names:", erased, err)
			}
			if erased && !synced {
				t.Fatal("clean not-found acknowledged without durable directory sync")
			}
			if prefix != "" {
				got, err := root.ReadFile(prefix + string(id))
				if err != nil || !bytes.Equal(got, []byte("partial")) {
					t.Fatal("status changed retained bytes:", err)
				}
			}
		})
	}
}

func TestPrivacyArchiveFileStoreEraseValidatesBothNamesBeforeRemoval(t *testing.T) {
	for _, badPrefix := range []string{"stage-", "object-"} {
		for _, shape := range []string{"directory", "symlink", "shared file"} {
			t.Run(badPrefix+shape, func(t *testing.T) {
				root, directory := privacyArchiveFileStoreTestRoot(t)
				id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
				goodPrefix := "stage-"
				if badPrefix == goodPrefix {
					goodPrefix = "object-"
				}
				privacyArchiveErasureWrite(t, directory, goodPrefix+string(id), []byte("must remain"), 0o600)
				badPath := filepath.Join(directory, badPrefix+string(id))
				target := filepath.Join(t.TempDir(), "outside-target")
				if err := os.WriteFile(target, []byte("outside bytes"), 0o600); err != nil {
					t.Fatal(err)
				}
				switch shape {
				case "directory":
					if err := os.Mkdir(badPath, 0o700); err != nil {
						t.Fatal(err)
					}
				case "symlink":
					if err := os.Symlink(target, badPath); err != nil {
						t.Fatal(err)
					}
				case "shared file":
					privacyArchiveErasureWrite(t, directory, badPrefix+string(id), []byte("shared"), 0o644)
				}
				store, err := newPrivacyArchiveFileStore(root, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.erase(t.Context(), id); !errors.Is(err, errPrivacyArchiveFileStore) || errors.Is(err, errPrivacyArchiveStoreOutcomeUnknown) {
					t.Fatal("unexpected entry was not rejected before any delete attempt:", err)
				}
				got, err := root.ReadFile(goodPrefix + string(id))
				if err != nil || !bytes.Equal(got, []byte("must remain")) {
					t.Fatal("valid name was removed before the other name was validated:", err)
				}
				if _, err := root.Lstat(badPrefix + string(id)); err != nil {
					t.Fatal("unexpected entry was removed:", err)
				}
				if erased, err := store.observeErased(t.Context(), id); erased || !errors.Is(err, errPrivacyArchiveStoreOutcomeUnknown) {
					t.Fatal("contradictory status was not outcome-unknown:", erased, err)
				}
				got, err = os.ReadFile(target)
				if err != nil || !bytes.Equal(got, []byte("outside bytes")) {
					t.Fatal("erasure followed a symlink:", err)
				}
			})
		}
	}
}

func TestPrivacyArchiveFileStoreErasureRejectsNoncanonicalIDsAndInvalidInputs(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	store, err := newPrivacyArchiveFileStore(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", "../outside", "/outside", "AQEBAQEBAQEBAQEBAQEBAQ/../../outside", "AAAAAAAAAAAAAAAAAAAAAA", "AQEBAQEBAQEBAQEBAQEBAR", "AQEBAQEBAQEBAQEBAQEBAQ==", " AQEBAQEBAQEBAQEBAQEBAQ", "AQEBAQEBAQEBAQEBAQEBAQ\x00"} {
		t.Run(raw, func(t *testing.T) {
			if err := store.erase(t.Context(), privacyArchiveObjectID(raw)); !errors.Is(err, errPrivacyArchiveFileStore) {
				t.Fatal("invalid erasure ID accepted:", err)
			}
			if erased, err := store.observeErased(t.Context(), privacyArchiveObjectID(raw)); erased || !errors.Is(err, errPrivacyArchiveFileStore) {
				t.Fatal("invalid status ID accepted:", erased, err)
			}
		})
	}
	id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	for _, invalidStore := range []*privacyArchiveFileStore{nil, {}, {root: root}} {
		if err := invalidStore.erase(t.Context(), id); !errors.Is(err, errPrivacyArchiveFileStore) {
			t.Fatal("invalid erasure store accepted:", err)
		}
		if erased, err := invalidStore.observeErased(t.Context(), id); erased || !errors.Is(err, errPrivacyArchiveFileStore) {
			t.Fatal("invalid status store accepted:", erased, err)
		}
	}
	if err := store.erase(nil, id); !errors.Is(err, errPrivacyArchiveFileStore) {
		t.Fatal("nil erasure context accepted:", err)
	}
	if erased, err := store.observeErased(nil, id); erased || !errors.Is(err, errPrivacyArchiveFileStore) {
		t.Fatal("nil status context accepted:", erased, err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("invalid inputs changed the private directory:", err)
	}
}

func TestPrivacyArchiveFileStoreErasureLostSyncCanBeReconciledByStatus(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	for _, prefix := range []string{"stage-", "object-"} {
		privacyArchiveErasureWrite(t, directory, prefix+string(id), []byte("ciphertext"), 0o600)
	}
	failure := errors.New("private underlying filesystem detail")
	syncs := 0
	store, err := newPrivacyArchiveFileStore(root, func(root *os.Root) error {
		syncs++
		if syncs <= 2 {
			return failure
		}
		return syncPrivacyArchiveDirectory(root)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.erase(t.Context(), id); !errors.Is(err, errPrivacyArchiveStoreOutcomeUnknown) || errors.Is(err, failure) || strings.Contains(err.Error(), failure.Error()) {
		t.Fatal("lost erasure acknowledgement was not private and outcome-unknown:", err)
	}
	privacyArchiveErasureAssertAbsent(t, root, id)
	if erased, err := store.observeErased(t.Context(), id); erased || !errors.Is(err, errPrivacyArchiveStoreOutcomeUnknown) || errors.Is(err, failure) {
		t.Fatal("status claimed erasure despite lost sync:", erased, err)
	}
	if erased, err := store.observeErased(t.Context(), id); !erased || err != nil || syncs != 3 {
		t.Fatal("status did not recover by syncing the absent names:", erased, err, syncs)
	}
}

func TestPrivacyArchiveFileStoreErasureCancellationBeforeAndAfterEffect(t *testing.T) {
	for _, cancelAtSync := range []bool{false, true} {
		t.Run(map[bool]string{false: "before delete", true: "after delete"}[cancelAtSync], func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
			privacyArchiveErasureWrite(t, directory, "object-"+string(id), []byte("ciphertext"), 0o600)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store, err := newPrivacyArchiveFileStore(root, func(root *os.Root) error {
				cancel()
				return syncPrivacyArchiveDirectory(root)
			})
			if err != nil {
				t.Fatal(err)
			}
			if !cancelAtSync {
				cancel()
			}
			err = store.erase(ctx, id)
			if !errors.Is(err, context.Canceled) || errors.Is(err, errPrivacyArchiveStoreOutcomeUnknown) != cancelAtSync {
				t.Fatal("cancellation did not preserve the delete effect boundary:", err)
			}
			if cancelAtSync {
				privacyArchiveErasureAssertAbsent(t, root, id)
				reopened, err := newPrivacyArchiveFileStore(root, nil)
				if err != nil {
					t.Fatal(err)
				}
				if erased, err := reopened.observeErased(t.Context(), id); !erased || err != nil {
					t.Fatal("fresh status could not reconcile after cancelled acknowledgement:", erased, err)
				}
			} else if _, err := root.Lstat("object-" + string(id)); err != nil {
				t.Fatal("cancelled call removed bytes before any effect:", err)
			}
		})
	}
}

func TestPrivacyArchiveFileStoreObserveErasedRejectsCancelledOrContradictoryAcknowledgement(t *testing.T) {
	for _, contradiction := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancelled", true: "name reappeared"}[contradiction], func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			store, err := newPrivacyArchiveFileStore(root, func(root *os.Root) error {
				if contradiction {
					privacyArchiveErasureWrite(t, directory, "stage-"+string(id), []byte("unexpected writer"), 0o600)
				} else {
					cancel()
				}
				return syncPrivacyArchiveDirectory(root)
			})
			if err != nil {
				t.Fatal(err)
			}
			if erased, err := store.observeErased(ctx, id); erased || !errors.Is(err, errPrivacyArchiveStoreOutcomeUnknown) {
				t.Fatal("contradictory or cancelled acknowledgement reported erased:", erased, err)
			}
		})
	}
}

func privacyArchiveErasureWrite(t *testing.T, directory, name string, content []byte, mode os.FileMode) {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, content, mode); err != nil {
		t.Fatal("create private erasure fixture:", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal("set erasure fixture permissions:", err)
	}
}

func privacyArchiveErasureAssertAbsent(t *testing.T, root *os.Root, id privacyArchiveObjectID) {
	t.Helper()
	for _, prefix := range []string{"stage-", "object-"} {
		if _, err := root.Lstat(prefix + string(id)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("reserved archive name is not confirmed absent:", prefix, err)
		}
	}
}
