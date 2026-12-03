package reference

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestStageVerifiedPrivacyDownloadReturnsExactPlaintextAndOwnsSource(t *testing.T) {
	for _, size := range []int{1, 65536, 65537, 1<<20 + 123} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			fixture := newPrivacyArchiveCipherFixture(t)
			plaintext := privacyArchiveTestBytes(size)
			expected := privacyArchiveExpected(plaintext)
			binding := privacyArchiveTestBinding(t)
			ciphertext := fixture.encrypt(t, plaintext, binding, expected)
			source := &privacyDownloadTestSource{Reader: bytes.NewReader(ciphertext)}
			source.beforeRead = func() { privacyDownloadAssertNoFiles(t, directory) }

			reader, err := stageVerifiedPrivacyDownload(t.Context(), root, fixture.cipher, source, binding, expected)
			if err != nil {
				t.Fatal("stage authenticated plaintext:", err)
			}
			defer reader.Close()
			if source.closes != 1 || source.readBytes != len(ciphertext) {
				t.Fatal("plaintext escaped before the entire owned ciphertext was consumed and closed")
			}
			privacyDownloadAssertNoFiles(t, directory)
			recovered, err := io.ReadAll(reader)
			if err != nil || !bytes.Equal(recovered, plaintext) || privacyArchiveExpected(recovered) != expected {
				t.Fatal("download changed the exact plaintext bytes or whole-document digest:", err)
			}
			if err := reader.Close(); err != nil {
				t.Fatal("close owned plaintext:", err)
			}
			if _, err := reader.Read(make([]byte, 1)); !errors.Is(err, errPrivacyArchiveCipher) {
				t.Fatal("closed plaintext handle remained usable or disclosed an OS error:", err)
			}
			privacyDownloadAssertNoFiles(t, directory)
			if _, err := root.Stat("."); err != nil {
				t.Fatal("download closed the borrowed root:", err)
			}
		})
	}
}

func TestStageVerifiedPrivacyDownloadRejectsUnauthenticatedOrInexactSource(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(150001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	corrupt := bytes.Clone(ciphertext)
	corrupt[len(corrupt)/2] ^= 1
	wrongDigest := expected
	wrongDigest.Digest[0] ^= 1
	short := expected
	short.Bytes--
	long := expected
	long.Bytes++
	wrongKey := binding
	wrongKey.KeyVersion = 8
	wrongSnapshot := binding
	wrongSnapshot.Snapshot = privacyArchiveTestSnapshot(t, func(s *identity.PrivacyExportSnapshotSpecV1) { s.PrivacyEpoch++ })
	tooLarge := binding
	tooLarge.MaximumBytes = privacyArchiveMaximum + 1
	tooSmall := binding
	tooSmall.MaximumBytes = uint64(len(ciphertext) - 1)
	for _, test := range []struct {
		name     string
		data     []byte
		binding  privacyArchiveCipherBinding
		expected privacyArchivePlaintext
	}{
		{"corrupt", corrupt, binding, expected},
		{"truncated", ciphertext[:len(ciphertext)-1], binding, expected},
		{"trailing byte", append(bytes.Clone(ciphertext), 0), binding, expected},
		{"trailing object", append(bytes.Clone(ciphertext), ciphertext...), binding, expected},
		{"wrong digest", ciphertext, binding, wrongDigest},
		{"short plaintext", ciphertext, binding, short},
		{"long plaintext", ciphertext, binding, long},
		{"wrong key", ciphertext, wrongKey, expected},
		{"wrong snapshot", ciphertext, wrongSnapshot, expected},
		{"above aggregate ceiling", ciphertext, tooLarge, expected},
		{"above retained bound", ciphertext, tooSmall, expected},
	} {
		t.Run(test.name, func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			source := &privacyDownloadTestSource{Reader: bytes.NewReader(test.data)}
			reader, err := stageVerifiedPrivacyDownload(t.Context(), root, fixture.cipher, source, test.binding, test.expected)
			if reader != nil || !errors.Is(err, errPrivacyArchiveCipher) || source.closes != 1 {
				t.Fatal("inexact ciphertext returned plaintext, leaked ownership or disclosed a raw error:", err)
			}
			privacyDownloadAssertNoFiles(t, directory)
		})
	}
}

func TestStageVerifiedPrivacyDownloadSpoolsOnlyPrivateEncryptedBytes(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := bytes.Repeat([]byte("private portable export content"), 5000)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	source := &privacyDownloadTestSource{Reader: bytes.NewReader(fixture.encrypt(t, plaintext, binding, expected))}
	reader, err := stageVerifiedPrivacyDownload(t.Context(), root, fixture.cipher, source, binding, expected)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	staged := reader.(*privacyDownloadPlaintext)
	info, err := staged.file.Stat()
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() > privacyArchiveMaximum+(1<<20) {
		t.Fatal("detached spool is not a private bounded file:", err)
	}
	stored := make([]byte, info.Size())
	if _, err := staged.file.ReadAt(stored, 0); err != nil {
		t.Fatal("inspect detached spool:", err)
	}
	if !bytes.HasPrefix(stored, []byte("age-encryption.org/v1\n")) || bytes.Contains(stored, []byte("private portable export content")) {
		t.Fatal("detached file contains plaintext rather than an age-encrypted stream")
	}
	privacyDownloadAssertNoFiles(t, directory)
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := staged.file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("closing the plaintext handle retained its detached file:", err)
	}
}

func TestStageVerifiedPrivacyDownloadDiscardsOnCancellationAndSourceFailures(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(150001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	privateFailure := errors.New("private-root-and-key-reference")
	for _, when := range []string{"before", "during read", "during close", "read failure", "close failure"} {
		t.Run(when, func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			source := &privacyDownloadTestSource{Reader: bytes.NewReader(ciphertext)}
			want := error(context.Canceled)
			switch when {
			case "before":
				cancel()
			case "during read":
				source.beforeRead = cancel
			case "during close":
				source.beforeClose = cancel
			case "read failure":
				source.Reader = privacyArchiveErrorReader{failure: privateFailure}
				want = errPrivacyArchiveCipher
			case "close failure":
				source.closeErr = privateFailure
				want = errPrivacyArchiveCipher
			}
			reader, err := stageVerifiedPrivacyDownload(ctx, root, fixture.cipher, source, binding, expected)
			if reader != nil || !errors.Is(err, want) || source.closes != 1 {
				t.Fatal("failed staging exposed plaintext, lost cancellation or leaked its owned source:", err)
			}
			privacyDownloadAssertNoFiles(t, directory)
		})
	}
}

func TestStageVerifiedPrivacyDownloadRejectsUnavailableConstruction(t *testing.T) {
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := []byte(`{"format":"identity-portable-json-v1"}`)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	ciphertext := fixture.encrypt(t, plaintext, binding, expected)
	for _, which := range []string{"nil context", "nil root", "closed root", "shared root", "nil cipher"} {
		t.Run(which, func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			ctx := t.Context()
			cipher := fixture.cipher
			switch which {
			case "nil context":
				ctx = nil
			case "nil root":
				root = nil
			case "closed root":
				closed, err := os.OpenRoot(directory)
				if err != nil {
					t.Fatal(err)
				}
				if err := closed.Close(); err != nil {
					t.Fatal(err)
				}
				root = closed
			case "shared root":
				if err := os.Chmod(directory, 0o750); err != nil {
					t.Fatal(err)
				}
			case "nil cipher":
				cipher = nil
			}
			source := &privacyDownloadTestSource{Reader: bytes.NewReader(ciphertext)}
			reader, err := stageVerifiedPrivacyDownload(ctx, root, cipher, source, binding, expected)
			if reader != nil || !errors.Is(err, errPrivacyArchiveCipher) || source.closes != 1 {
				t.Fatal("invalid construction returned plaintext or lost its owned source:", err)
			}
			privacyDownloadAssertNoFiles(t, directory)
		})
	}
}

func TestStageVerifiedPrivacyDownloadCancelsReturnedStream(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	fixture := newPrivacyArchiveCipherFixture(t)
	plaintext := privacyArchiveTestBytes(150001)
	expected := privacyArchiveExpected(plaintext)
	binding := privacyArchiveTestBinding(t)
	source := &privacyDownloadTestSource{Reader: bytes.NewReader(fixture.encrypt(t, plaintext, binding, expected))}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader, err := stageVerifiedPrivacyDownload(ctx, root, fixture.cipher, source, binding, expected)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	cancel()
	if n, err := reader.Read(make([]byte, 1)); n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled download released additional plaintext:", n, err)
	}
	privacyDownloadAssertNoFiles(t, directory)
}

type privacyDownloadTestSource struct {
	io.Reader
	beforeRead  func()
	beforeClose func()
	closeErr    error
	closes      int
	readBytes   int
}

func (s *privacyDownloadTestSource) Read(p []byte) (int, error) {
	if s.beforeRead != nil {
		s.beforeRead()
	}
	n, err := s.Reader.Read(p)
	s.readBytes += n
	return n, err
}

func (s *privacyDownloadTestSource) Close() error {
	s.closes++
	if s.beforeClose != nil {
		s.beforeClose()
	}
	return s.closeErr
}

func privacyDownloadAssertNoFiles(t *testing.T, directory string) {
	t.Helper()
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Fatal("download retained a named staging file:", entries, err)
	}
}
