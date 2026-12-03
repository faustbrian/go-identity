package reference

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestPrivacyArchiveFileStorePrivateRoundTrip(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	store, err := newPrivacyArchiveFileStore(root, nil)
	if err != nil {
		t.Fatal("construct private store:", err)
	}
	id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	ciphertext := bytes.Repeat([]byte{0, 0xff, 0x80, 'a', 'g', 'e', '\n'}, 10001)
	expected := privacyArchiveFileStoreTestReceipt(ciphertext)
	if err := store.put(t.Context(), id, bytes.NewReader(ciphertext), expected); err != nil {
		t.Fatal("retain complete ciphertext:", err)
	}
	privacyArchiveFileStoreAssertObject(t, store, id, expected, ciphertext)
	info, err := os.Stat(filepath.Join(directory, "object-"+string(id)))
	if err != nil {
		t.Fatal("inspect retained object:", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		t.Fatal("retained ciphertext is not a private regular file:", info.Mode())
	}
	if _, err := root.Stat("."); err != nil {
		t.Fatal("store closed the caller-owned root:", err)
	}
}

func TestPrivacyArchiveFileStoreReopensAnAuthenticatedEncryptedArchive(t *testing.T) {
	ctx := t.Context()
	root, _ := privacyArchiveFileStoreTestRoot(t)
	store, err := newPrivacyArchiveFileStore(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	fixture := newPrivacyArchiveCipherFixture(t)
	binding := privacyArchiveTestBinding(t)
	plaintext := []byte(`{"format":"identity-portable-json-v1","identity":[{"id":"opaque-fixture-identity","name":"Private export data"}]}`)
	wantPlaintext := privacyArchiveExpected(plaintext)
	ciphertext := fixture.encrypt(t, plaintext, binding, wantPlaintext)
	object := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	receipt := privacyArchiveFileStoreTestReceipt(ciphertext)
	if err := store.put(ctx, object, bytes.NewReader(ciphertext), receipt); err != nil {
		t.Fatal("store encrypted export", err)
	}
	stored, err := root.ReadFile("object-" + string(object))
	if err != nil || !bytes.Equal(stored, ciphertext) || bytes.Contains(stored, plaintext) {
		t.Fatal("private storage did not retain the exact ciphertext only", err)
	}
	reader, err := store.open(ctx, object, receipt)
	if err != nil {
		t.Fatal("reopen exact private object", err)
	}
	defer reader.Close()
	var output bytes.Buffer
	if err := fixture.cipher.decrypt(ctx, &output, reader, binding, wantPlaintext); err != nil || !bytes.Equal(output.Bytes(), plaintext) {
		t.Fatal("stored object did not recover its exact authenticated plaintext", err)
	}
}

func TestPrivacyArchiveFileStoreRejectsMissingOrSharedRoot(t *testing.T) {
	if store, err := newPrivacyArchiveFileStore(nil, nil); err == nil || store != nil {
		t.Fatal("missing root accepted")
	}
	for _, mode := range []os.FileMode{0o750, 0o707, 0o777} {
		t.Run(mode.String(), func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			if err := os.Chmod(directory, mode); err != nil {
				t.Fatal(err)
			}
			if store, err := newPrivacyArchiveFileStore(root, nil); err == nil || store != nil {
				t.Fatal("root with group or other access accepted")
			}
		})
	}
}

func TestPrivacyArchiveFileStoreExactRetryDoesNotOverwriteConflictingObject(t *testing.T) {
	root, _ := privacyArchiveFileStoreTestRoot(t)
	store, err := newPrivacyArchiveFileStore(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	ciphertext := []byte("opaque ciphertext one")
	expected := privacyArchiveFileStoreTestReceipt(ciphertext)
	for attempt := 0; attempt < 2; attempt++ {
		if err := store.put(t.Context(), id, bytes.NewReader(ciphertext), expected); err != nil {
			t.Fatal("exact immutable retry rejected:", err)
		}
	}
	conflict := []byte("opaque ciphertext two")
	if err := store.put(t.Context(), id, bytes.NewReader(conflict), privacyArchiveFileStoreTestReceipt(conflict)); err == nil {
		t.Fatal("same object ID overwrote a different ciphertext")
	}
	privacyArchiveFileStoreAssertObject(t, store, id, expected, ciphertext)
	for _, changed := range []privacyArchiveObjectReceipt{
		{Bytes: expected.Bytes - 1, Digest: expected.Digest},
		{Bytes: expected.Bytes + 1, Digest: expected.Digest},
		{Bytes: expected.Bytes, Digest: sha256.Sum256(conflict)},
	} {
		privacyArchiveFileStoreAssertOpenDenied(t, store, id, changed)
	}
}

func TestPrivacyArchiveFileStoreBadInputNeverInstallsFinalObject(t *testing.T) {
	ciphertext := []byte("opaque complete ciphertext")
	expected := privacyArchiveFileStoreTestReceipt(ciphertext)
	sourceFailure := errors.New("synthetic ciphertext source failure")
	for _, test := range []struct {
		name     string
		source   func() io.Reader
		expected privacyArchiveObjectReceipt
	}{
		{"short source", func() io.Reader { return bytes.NewReader(ciphertext[:len(ciphertext)-1]) }, expected},
		{"long source", func() io.Reader { return bytes.NewReader(append(bytes.Clone(ciphertext), 0)) }, expected},
		{"wrong digest", func() io.Reader { return bytes.NewReader(ciphertext) }, privacyArchiveObjectReceipt{Bytes: expected.Bytes, Digest: sha256.Sum256([]byte("different"))}},
		{"source error after complete bytes", func() io.Reader {
			return io.MultiReader(bytes.NewReader(ciphertext), privacyArchiveFileStoreReaderFunc(func([]byte) (int, error) { return 0, sourceFailure }))
		}, expected},
		{"source bytes and error together", func() io.Reader {
			return privacyArchiveFileStoreReaderFunc(func(p []byte) (int, error) { return copy(p, ciphertext), sourceFailure })
		}, expected},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, _ := privacyArchiveFileStoreTestRoot(t)
			store, err := newPrivacyArchiveFileStore(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
			if err := store.put(t.Context(), id, test.source(), test.expected); err == nil {
				t.Fatal("incomplete or unauthenticated input acknowledged")
			}
			privacyArchiveFileStoreAssertUnpublished(t, root, store, id, expected)
		})
	}
}

func TestPrivacyArchiveFileStoreCancellationNeverInstallsFinalObject(t *testing.T) {
	for _, cancelDuringRead := range []bool{false, true} {
		name := "before read"
		if cancelDuringRead {
			name = "during read"
		}
		t.Run(name, func(t *testing.T) {
			root, _ := privacyArchiveFileStoreTestRoot(t)
			store, err := newPrivacyArchiveFileStore(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
			ciphertext := []byte("opaque complete ciphertext")
			expected := privacyArchiveFileStoreTestReceipt(ciphertext)
			var source io.Reader = bytes.NewReader(ciphertext)
			if cancelDuringRead {
				source = privacyArchiveFileStoreReaderFunc(func(p []byte) (int, error) {
					cancel()
					return copy(p, ciphertext), io.EOF
				})
			} else {
				cancel()
			}
			if err := store.put(ctx, id, source, expected); !errors.Is(err, context.Canceled) {
				t.Fatal("cancellation was not preserved:", err)
			}
			privacyArchiveFileStoreAssertUnpublished(t, root, store, id, expected)
		})
	}
}

func TestPrivacyArchiveFileStoreLostDirectorySyncAcknowledgmentRecoversExactInstalledObject(t *testing.T) {
	root, _ := privacyArchiveFileStoreTestRoot(t)
	id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	ciphertext := []byte("opaque retained ciphertext")
	expected := privacyArchiveFileStoreTestReceipt(ciphertext)
	syncFailure := errors.New("synthetic directory sync failure")
	syncCalls := 0
	syncDirectory := func(directory *os.Root) error {
		syncCalls++
		retained, err := directory.ReadFile("object-" + string(id))
		if err != nil || !bytes.Equal(retained, ciphertext) {
			t.Fatal("directory sync happened without the exact installed final object:", err)
		}
		if syncCalls == 1 {
			return syncFailure
		}
		file, err := directory.Open(".")
		if err != nil {
			return err
		}
		defer file.Close()
		return file.Sync()
	}
	store, err := newPrivacyArchiveFileStore(root, syncDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.put(t.Context(), id, bytes.NewReader(ciphertext), expected); !errors.Is(err, errPrivacyArchiveStoreOutcomeUnknown) {
		t.Fatal("installed object with failed directory sync was not outcome-unknown:", err)
	}
	if syncCalls != 1 {
		t.Fatal("failed directory sync was silently retried:", syncCalls)
	}
	reopened, err := newPrivacyArchiveFileStore(root, syncDirectory)
	if err != nil {
		t.Fatal("reopen after lost acknowledgment:", err)
	}
	if err := reopened.put(t.Context(), id, bytes.NewReader(ciphertext), expected); err != nil {
		t.Fatal("exact retry could not recover the already-installed object:", err)
	}
	if syncCalls != 2 {
		t.Fatal("exact retry acknowledged without resyncing its directory:", syncCalls)
	}
	privacyArchiveFileStoreAssertObject(t, reopened, id, expected, ciphertext)
}

func TestPrivacyArchiveFileStoreCommittedCorruptionIsRejectedBeforeReturningReader(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	store, err := newPrivacyArchiveFileStore(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	ciphertext := []byte("opaque retained ciphertext")
	expected := privacyArchiveFileStoreTestReceipt(ciphertext)
	if err := store.put(t.Context(), id, bytes.NewReader(ciphertext), expected); err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(ciphertext)
	corrupt[len(corrupt)/2] ^= 0x40
	if err := os.WriteFile(filepath.Join(directory, "object-"+string(id)), corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	privacyArchiveFileStoreAssertOpenDenied(t, store, id, expected)
	if err := store.put(t.Context(), id, bytes.NewReader(ciphertext), expected); err == nil {
		t.Fatal("retry trusted metadata instead of rechecking the retained ciphertext")
	}
	retained, err := root.ReadFile("object-" + string(id))
	if err != nil || !bytes.Equal(retained, corrupt) {
		t.Fatal("retry silently replaced the conflicting retained object:", err)
	}
}

func TestPrivacyArchiveFileStoreRejectsNoncanonicalObjectIDs(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	store, err := newPrivacyArchiveFileStore(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := []byte("opaque ciphertext")
	expected := privacyArchiveFileStoreTestReceipt(ciphertext)
	for _, raw := range []string{
		"", "../outside", "../../outside", "/outside", "AQEBAQEBAQEBAQEBAQEBAQ/../../outside",
		"AAAAAAAAAAAAAAAAAAAAAA", "AQEBAQEBAQEBAQEBAQEBAR", "AQEBAQEBAQEBAQEBAQEBAQ==",
		" AQEBAQEBAQEBAQEBAQEBAQ", "AQEBAQEBAQEBAQEBAQEBAQ\x00",
	} {
		t.Run(raw, func(t *testing.T) {
			id := privacyArchiveObjectID(raw)
			if err := store.put(t.Context(), id, bytes.NewReader(ciphertext), expected); err == nil {
				t.Fatal("noncanonical object ID accepted")
			}
			privacyArchiveFileStoreAssertOpenDenied(t, store, id, expected)
		})
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("invalid object IDs changed the private directory:", err)
	}
}

func TestPrivacyArchiveFileStoreRootIsolation(t *testing.T) {
	firstRoot, _ := privacyArchiveFileStoreTestRoot(t)
	secondRoot, _ := privacyArchiveFileStoreTestRoot(t)
	first, err := newPrivacyArchiveFileStore(firstRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := newPrivacyArchiveFileStore(secondRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
	firstBytes, secondBytes := []byte("first root ciphertext"), []byte("second root ciphertext")
	firstReceipt, secondReceipt := privacyArchiveFileStoreTestReceipt(firstBytes), privacyArchiveFileStoreTestReceipt(secondBytes)
	if err := first.put(t.Context(), id, bytes.NewReader(firstBytes), firstReceipt); err != nil {
		t.Fatal(err)
	}
	privacyArchiveFileStoreAssertOpenDenied(t, second, id, firstReceipt)
	if err := second.put(t.Context(), id, bytes.NewReader(secondBytes), secondReceipt); err != nil {
		t.Fatal("same opaque ID in another root was not isolated:", err)
	}
	privacyArchiveFileStoreAssertObject(t, first, id, firstReceipt, firstBytes)
	privacyArchiveFileStoreAssertObject(t, second, id, secondReceipt, secondBytes)
}

func TestPrivacyArchiveFileStoreDoesNotFollowFinalObjectSymlinks(t *testing.T) {
	for _, outside := range []bool{false, true} {
		name := "inside root"
		if outside {
			name = "outside root"
		}
		t.Run(name, func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			store, err := newPrivacyArchiveFileStore(root, nil)
			if err != nil {
				t.Fatal(err)
			}
			id := privacyArchiveObjectID("AQEBAQEBAQEBAQEBAQEBAQ")
			ciphertext := []byte("opaque symlink target ciphertext")
			expected := privacyArchiveFileStoreTestReceipt(ciphertext)
			target := filepath.Join(directory, "target")
			if outside {
				target = filepath.Join(t.TempDir(), "outside")
			}
			if err := os.WriteFile(target, ciphertext, 0o600); err != nil {
				t.Fatal(err)
			}
			linkTarget := "target"
			if outside {
				linkTarget = target
			}
			if err := os.Symlink(linkTarget, filepath.Join(directory, "object-"+string(id))); err != nil {
				t.Fatal("create symlink fixture:", err)
			}
			privacyArchiveFileStoreAssertOpenDenied(t, store, id, expected)
			if err := store.put(t.Context(), id, bytes.NewReader(ciphertext), expected); err == nil {
				t.Fatal("symlink was acknowledged as an already-retained object")
			}
			retained, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(retained, ciphertext) {
				t.Fatal("store changed the symlink target:", err)
			}
			info, err := root.Lstat("object-" + string(id))
			if err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatal("store replaced the pre-existing symlink:", err)
			}
		})
	}
}

func privacyArchiveFileStoreTestRoot(t *testing.T) (*os.Root, string) {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error("close caller-owned root:", err)
		}
	})
	return root, directory
}

func privacyArchiveFileStoreTestReceipt(ciphertext []byte) privacyArchiveObjectReceipt {
	return privacyArchiveObjectReceipt{Bytes: uint64(len(ciphertext)), Digest: sha256.Sum256(ciphertext)}
}

func privacyArchiveFileStoreAssertObject(t *testing.T, store *privacyArchiveFileStore, id privacyArchiveObjectID, expected privacyArchiveObjectReceipt, ciphertext []byte) {
	t.Helper()
	reader, err := store.open(t.Context(), id, expected)
	if err != nil {
		t.Fatal("open verified ciphertext:", err)
	}
	if reader == nil {
		t.Fatal("successful open returned no reader")
	}
	defer reader.Close()
	retained, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(retained, ciphertext) {
		t.Fatal("retained ciphertext changed:", err)
	}
}

func privacyArchiveFileStoreAssertOpenDenied(t *testing.T, store *privacyArchiveFileStore, id privacyArchiveObjectID, expected privacyArchiveObjectReceipt) {
	t.Helper()
	reader, err := store.open(t.Context(), id, expected)
	if reader != nil {
		reader.Close()
		t.Fatal("unverified ciphertext reader escaped the store")
	}
	if err == nil {
		t.Fatal("unavailable or conflicting object opened successfully")
	}
}

func privacyArchiveFileStoreAssertUnpublished(t *testing.T, root *os.Root, store *privacyArchiveFileStore, id privacyArchiveObjectID, expected privacyArchiveObjectReceipt) {
	t.Helper()
	privacyArchiveFileStoreAssertOpenDenied(t, store, id, expected)
	if _, err := root.Lstat("object-" + string(id)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed write installed a final object:", err)
	}
}

type privacyArchiveFileStoreReaderFunc func([]byte) (int, error)

func (read privacyArchiveFileStoreReaderFunc) Read(p []byte) (int, error) {
	return read(p)
}
