package reference

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"testing"
)

func TestPrivacyExportWorkerSpoolRoundTripsAtThePlaintextBound(t *testing.T) {
	for _, size := range []int{0, 1, 65536, 65537, 150001} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			maximum := uint64(max(size, 1))
			spool, err := newPrivacyExportWorkerSpool(t.Context(), root, maximum)
			if err != nil {
				t.Fatal("create private spool:", err)
			}
			defer spool.Close()
			privacyDownloadAssertNoFiles(t, directory)
			plaintext := privacyArchiveTestBytes(size)
			for offset := 0; offset < len(plaintext); {
				end := min(offset+4093, len(plaintext))
				if n, err := spool.Write(plaintext[offset:end]); n != end-offset || err != nil {
					t.Fatal("write bounded fragment:", n, err)
				}
				offset = end
				privacyDownloadAssertNoFiles(t, directory)
			}
			reader, err := spool.Open()
			if err != nil {
				t.Fatal("seal and open fragment:", err)
			}
			got, err := io.ReadAll(reader)
			if err != nil || !bytes.Equal(got, plaintext) {
				t.Fatal("exact-limit fragment did not end at authenticated EOF:", err)
			}
			if n, err := reader.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
				t.Fatal("forward-only source did not preserve EOF:", n, err)
			}
			privacyDownloadAssertNoFiles(t, directory)
		})
	}
}

func TestPrivacyExportWorkerSpoolStoresOnlyPrivateDetachedCiphertext(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	plaintext := bytes.Repeat([]byte("worker-private-fragment-content"), 5000)
	maximum := uint64(len(plaintext))
	spool, err := newPrivacyExportWorkerSpool(t.Context(), root, maximum)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	if _, err := spool.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if _, err := spool.Open(); err != nil {
		t.Fatal(err)
	}
	file := spool.file
	info, err := file.Stat()
	if err != nil || info.Mode().Perm() != 0o600 || uint64(info.Size()) > maximum+(1<<20) {
		t.Fatal("worker spool is not a private bounded file:", err)
	}
	stored := make([]byte, info.Size())
	if _, err := file.ReadAt(stored, 0); err != nil {
		t.Fatal("inspect private ciphertext:", err)
	}
	if !bytes.HasPrefix(stored, []byte("age-encryption.org/v1\n")) || bytes.Contains(stored, []byte("worker-private-fragment-content")) {
		t.Fatal("private spool stored plaintext rather than an age stream")
	}
	privacyDownloadAssertNoFiles(t, directory)
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	privacyExportWorkerSpoolAssertClosed(t, file)
	if _, err := root.Stat("."); err != nil {
		t.Fatal("spool closed its caller-owned root:", err)
	}
}

func TestPrivacyExportWorkerSpoolHasOneForwardOnlySourceAndOneOwner(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	spool, err := newPrivacyExportWorkerSpool(t.Context(), root, 6)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	if _, err := spool.Write([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	reader, err := spool.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := reader.(io.Seeker); ok {
		t.Fatal("decoded source exposed rewind authority")
	}
	if _, ok := reader.(io.Closer); ok {
		t.Fatal("decoded source acquired the spool owner's close authority")
	}
	if again, err := spool.Open(); again != nil || !errors.Is(err, errPrivacyArchiveCipher) {
		t.Fatal("spool issued another decoded source:", err)
	}
	if n, err := spool.Write([]byte("x")); n != 0 || !errors.Is(err, errPrivacyArchiveCipher) {
		t.Fatal("sealed spool accepted additional plaintext:", n, err)
	}
	prefix := make([]byte, 2)
	if _, err := io.ReadFull(reader, prefix); err != nil || string(prefix) != "se" {
		t.Fatal("denied reuse invalidated the original owner's source:", err)
	}
	file := spool.file
	if err := spool.Close(); err != nil {
		t.Fatal(err)
	}
	if err := spool.Close(); err != nil {
		t.Fatal("close is not idempotent:", err)
	}
	privacyExportWorkerSpoolAssertClosed(t, file)
	if n, err := reader.Read(make([]byte, 1)); n != 0 || !errors.Is(err, errPrivacyArchiveCipher) {
		t.Fatal("discarded spool source released more plaintext:", n, err)
	}
	privacyDownloadAssertNoFiles(t, directory)
}

func TestPrivacyExportWorkerSpoolDiscardsTheWholeFragmentOnOverflow(t *testing.T) {
	root, directory := privacyArchiveFileStoreTestRoot(t)
	spool, err := newPrivacyExportWorkerSpool(t.Context(), root, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer spool.Close()
	file := spool.file
	if _, err := spool.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	if n, err := spool.Write([]byte("cd")); n != 0 || !errors.Is(err, errPrivacyArchiveCipher) {
		t.Fatal("overflow accepted a partial fragment:", n, err)
	}
	if reader, err := spool.Open(); reader != nil || !errors.Is(err, errPrivacyArchiveCipher) {
		t.Fatal("overflow retained a usable prefix:", err)
	}
	if n, err := spool.Write(nil); n != 0 || !errors.Is(err, errPrivacyArchiveCipher) {
		t.Fatal("failed spool became writable again:", n, err)
	}
	privacyExportWorkerSpoolAssertClosed(t, file)
	privacyDownloadAssertNoFiles(t, directory)
}

func TestPrivacyExportWorkerSpoolDiscardsOnStorageFailureOrShortWrite(t *testing.T) {
	for _, when := range []string{"write failure", "short write", "seal failure", "cancel during write", "cancel during seal"} {
		t.Run(when, func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			spool, err := newPrivacyExportWorkerSpool(ctx, root, 65537)
			if err != nil {
				t.Fatal(err)
			}
			defer spool.Close()
			file := spool.file
			fault := &privacyExportWorkerSpoolTestSink{failure: errors.New("private storage details")}
			want := error(errPrivacyArchiveCipher)
			if when == "short write" {
				fault.failure = nil
				fault.short = true
			}
			if when == "cancel during write" || when == "cancel during seal" {
				fault.cancel = cancel
				want = context.Canceled
			}
			spool.ciphertext.sink = fault
			if when == "seal failure" || when == "cancel during seal" {
				if _, err := spool.Write([]byte("fragment")); err != nil {
					t.Fatal("age did not buffer the short fragment:", err)
				}
				if reader, err := spool.Open(); reader != nil || !errors.Is(err, want) {
					t.Fatal("failed finalization issued a source:", err)
				}
			} else if n, err := spool.Write(make([]byte, 65537)); n != 0 || !errors.Is(err, want) {
				t.Fatal("failed storage write returned partial success:", n, err)
			}
			privacyExportWorkerSpoolAssertClosed(t, file)
			privacyDownloadAssertNoFiles(t, directory)
		})
	}
}

func TestPrivacyExportWorkerSpoolCancellationWinsAndDiscards(t *testing.T) {
	for _, when := range []string{"create", "write", "open", "read", "read callback"} {
		t.Run(when, func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if when == "create" {
				cancel()
			}
			spool, err := newPrivacyExportWorkerSpool(ctx, root, 65537)
			if when == "create" {
				if spool != nil || !errors.Is(err, context.Canceled) {
					t.Fatal("cancelled construction retained staging:", err)
				}
				privacyDownloadAssertNoFiles(t, directory)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer spool.Close()
			file := spool.file
			if when == "write" {
				cancel()
				if n, err := spool.Write(nil); n != 0 || !errors.Is(err, context.Canceled) {
					t.Fatal("cancelled write succeeded:", n, err)
				}
			} else {
				if _, err := spool.Write([]byte("fragment")); err != nil {
					t.Fatal(err)
				}
				if when == "open" {
					cancel()
				}
				reader, err := spool.Open()
				if when == "open" {
					if reader != nil || !errors.Is(err, context.Canceled) {
						t.Fatal("cancelled open returned plaintext:", err)
					}
				} else {
					if err != nil {
						t.Fatal(err)
					}
					if when == "read callback" {
						spool.reader = &privacyExportWorkerSpoolTestSource{cancel: cancel}
					} else {
						cancel()
					}
					if n, err := reader.Read(make([]byte, 1)); n != 0 || !errors.Is(err, context.Canceled) {
						t.Fatal("cancelled source released plaintext:", n, err)
					}
				}
			}
			if reader, err := spool.Open(); reader != nil || !errors.Is(err, context.Canceled) {
				t.Fatal("discarded spool hid cancellation:", err)
			}
			privacyExportWorkerSpoolAssertClosed(t, file)
			privacyDownloadAssertNoFiles(t, directory)
		})
	}
}

func TestPrivacyExportWorkerSpoolDiscardsUnauthenticatedOrUnavailableCiphertext(t *testing.T) {
	for _, which := range []string{"closed file", "truncated header", "corrupt header"} {
		t.Run(which, func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			spool, err := newPrivacyExportWorkerSpool(t.Context(), root, 6)
			if err != nil {
				t.Fatal(err)
			}
			defer spool.Close()
			file := spool.file
			if _, err := spool.Write([]byte("secret")); err != nil {
				t.Fatal(err)
			}
			if which == "closed file" {
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
			} else if which == "truncated header" {
				if err := file.Truncate(0); err != nil {
					t.Fatal(err)
				}
			} else {
				// Corrupt the authenticated header while preserving a valid file
				// handle; this must not issue even an empty decoded source.
				if _, err := file.WriteAt([]byte("x"), 0); err != nil {
					t.Fatal(err)
				}
			}
			if reader, err := spool.Open(); reader != nil || !errors.Is(err, errPrivacyArchiveCipher) {
				t.Fatal("unavailable or unauthenticated staging issued a source:", err)
			}
			privacyExportWorkerSpoolAssertClosed(t, file)
			privacyDownloadAssertNoFiles(t, directory)
		})
	}
}

func TestPrivacyExportWorkerSpoolRejectsUnsafeConstruction(t *testing.T) {
	for _, which := range []string{"nil context", "nil root", "closed root", "shared root", "zero maximum", "excessive maximum"} {
		t.Run(which, func(t *testing.T) {
			root, directory := privacyArchiveFileStoreTestRoot(t)
			ctx := t.Context()
			maximum := uint64(1)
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
			case "zero maximum":
				maximum = 0
			case "excessive maximum":
				maximum = privacyArchiveMaximum + 1
			}
			if spool, err := newPrivacyExportWorkerSpool(ctx, root, maximum); spool != nil || !errors.Is(err, errPrivacyArchiveCipher) {
				t.Fatal("unsafe construction created a spool:", err)
			}
			privacyDownloadAssertNoFiles(t, directory)
		})
	}
}

func privacyExportWorkerSpoolAssertClosed(t *testing.T, file *os.File) {
	t.Helper()
	if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Fatal("discarded spool retained its detached file:", err)
	}
}

type privacyExportWorkerSpoolTestSink struct {
	failure error
	short   bool
	cancel  context.CancelFunc
}

func (s *privacyExportWorkerSpoolTestSink) Write(data []byte) (int, error) {
	if s.cancel != nil {
		s.cancel()
	}
	if s.short {
		return len(data) - 1, nil
	}
	return 0, s.failure
}

type privacyExportWorkerSpoolTestSource struct {
	cancel context.CancelFunc
}

func (s *privacyExportWorkerSpoolTestSource) Read(data []byte) (int, error) {
	s.cancel()
	return copy(data, "private"), errors.New("private storage details")
}
