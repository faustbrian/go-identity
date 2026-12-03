package reference

import (
	"context"
	"crypto/rand"
	"io"
	"os"
	"time"

	"filippo.io/age"
)

// stageVerifiedPrivacyDownload consumes and closes the ciphertext obtained by
// an already-authorized caller. It neither grants authority nor interprets a
// capability. No plaintext is returned until the complete original archive,
// its captured snapshot, byte length and digest have authenticated.
//
// The borrowed root must remain private to its owner. Staging is unlinked
// before any content is written, and uses age with a fresh process-only key:
// an interrupted download must not leave recoverable plaintext on disk.
// The caller owns the returned reader and must close it; stream operations
// must not run concurrently. Cancellation is observed on each read, without
// introducing a background goroutine to own the handle.
func stageVerifiedPrivacyDownload(ctx context.Context, root *os.Root, cipher *privacyArchiveCipher, ciphertext io.ReadCloser, binding privacyArchiveCipherBinding, expected privacyArchivePlaintext) (io.ReadCloser, error) {
	return stageVerifiedPrivacyDownloadForResponse(ctx, ctx, root, cipher, ciphertext, binding, expected)
}

// The preparation deadline bounds decryption and verification, not the
// lifetime of a verified body. A successful body belongs to responseCtx.
func stageVerifiedPrivacyDownloadForResponse(prepareCtx, responseCtx context.Context, root *os.Root, cipher *privacyArchiveCipher, ciphertext io.ReadCloser, binding privacyArchiveCipherBinding, expected privacyArchivePlaintext) (result io.ReadCloser, err error) {
	if ciphertext == nil {
		return nil, errPrivacyArchiveCipher
	}
	if prepareCtx == nil || responseCtx == nil {
		_ = ciphertext.Close()
		return nil, errPrivacyArchiveCipher
	}
	deadline := time.Now().Add(30 * time.Minute)
	bounded, stop := context.WithDeadline(prepareCtx, deadline)
	defer stop()
	var file *os.File
	var staged *privacyDownloadPlaintext
	defer func() {
		closeErr := ciphertext.Close()
		switch {
		case bounded.Err() != nil:
			err = bounded.Err()
		case responseCtx.Err() != nil:
			err = responseCtx.Err()
		case closeErr != nil:
			err = errPrivacyArchiveCipher
		}
		if err != nil {
			if staged != nil {
				_ = staged.Close()
			} else if file != nil {
				_ = file.Close()
			}
			result = nil
		}
	}()
	if root == nil || cipher == nil {
		return nil, errPrivacyArchiveCipher
	}
	if err := bounded.Err(); err != nil {
		return nil, err
	}
	if err := responseCtx.Err(); err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errPrivacyArchiveCipher
	}

	name := "download-" + rand.Text()
	file, err = root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, privacyArchiveCipherFailure(bounded)
	}
	if err := root.Remove(name); err != nil {
		failure := privacyArchiveCipherFailure(bounded)
		_ = file.Close()
		file = nil
		// No content was written: make one bounded, root-scoped cleanup
		// attempt after closing a filesystem that could not unlink it open.
		_ = root.Remove(name)
		return nil, failure
	}
	key, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, privacyArchiveCipherFailure(bounded)
	}
	// age v1 frames add 16 bytes per 64 KiB, plus one final frame and
	// a small single-X25519 header. One MiB bounds that overhead even at
	// privacyArchiveMaximum (1 GiB); plaintext/source bounds remain the
	// existing cipher's responsibility and are never widened by staging.
	sink := &privacyArchiveCipherWriter{ctx: bounded, sink: file, remaining: privacyArchiveMaximum + (1 << 20)}
	encrypted, err := age.Encrypt(sink, key.Recipient())
	if err != nil {
		return nil, privacyArchiveCipherFailure(bounded)
	}
	if err := cipher.decrypt(bounded, encrypted, ciphertext, binding, expected); err != nil {
		return nil, err
	}
	if err := encrypted.Close(); err != nil {
		return nil, privacyArchiveCipherFailure(bounded)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, privacyArchiveCipherFailure(bounded)
	}
	plaintext, err := age.Decrypt(file, key)
	if err != nil || bounded.Err() != nil {
		return nil, privacyArchiveCipherFailure(bounded)
	}
	response, stopResponse := context.WithDeadline(responseCtx, deadline)
	staged = &privacyDownloadPlaintext{
		ctx: response, cancel: stopResponse, file: file,
		reader: &privacyArchiveCipherReader{ctx: response, source: plaintext, remaining: expected.Bytes},
	}
	return staged, nil
}

type privacyDownloadPlaintext struct {
	ctx    context.Context
	cancel context.CancelFunc
	file   *os.File
	reader io.Reader
	closed bool
}

func (r *privacyDownloadPlaintext) Read(data []byte) (int, error) {
	if r.closed {
		return 0, errPrivacyArchiveCipher
	}
	if err := r.ctx.Err(); err != nil {
		_ = r.Close()
		return 0, err
	}
	n, err := r.reader.Read(data)
	if contextErr := r.ctx.Err(); contextErr != nil {
		_ = r.Close()
		return 0, contextErr
	}
	if err != nil && err != io.EOF {
		_ = r.Close()
		return 0, errPrivacyArchiveCipher
	}
	return n, err
}

func (r *privacyDownloadPlaintext) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	r.cancel()
	r.reader = nil
	if err := r.file.Close(); err != nil {
		return errPrivacyArchiveCipher
	}
	return nil
}
