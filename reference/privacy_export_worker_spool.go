package reference

import (
	"context"
	"crypto/rand"
	"io"
	"os"

	"filippo.io/age"
)

// privacyExportWorkerSpool owns a single transient fragment, not a durable
// archive or download authority. Its caller owns Close and must keep it alive
// while consuming the one source returned by Open. All calls, including reads
// from that source, must remain with one owner and must not run concurrently.
// The context bounds the entire write/read lifetime; no background worker is
// started to retain the file after the owner has stopped.
type privacyExportWorkerSpool struct {
	ctx        context.Context
	file       *os.File
	key        *age.X25519Identity
	writer     io.WriteCloser
	ciphertext *privacyArchiveCipherWriter
	reader     io.Reader
	maximum    uint64
	written    uint64
	read       uint64
	opened     bool
	closed     bool
}

// newPrivacyExportWorkerSpool borrows a private root only during construction.
// A fresh process-only age key protects the detached file; no plaintext is
// written to disk, and no content is written before the file is unlinked.
func newPrivacyExportWorkerSpool(ctx context.Context, root *os.Root, maximum uint64) (*privacyExportWorkerSpool, error) {
	if ctx == nil {
		return nil, errPrivacyArchiveCipher
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if root == nil || maximum == 0 || maximum > privacyArchiveMaximum {
		return nil, errPrivacyArchiveCipher
	}
	file, err := openDetachedPrivacyExportFile(ctx, root)
	if err != nil {
		return nil, err
	}
	spool := &privacyExportWorkerSpool{ctx: ctx, file: file, maximum: maximum}
	key, err := age.GenerateX25519Identity()
	if err != nil {
		return nil, spool.discard()
	}
	spool.key = key
	// This is the existing download staging profile: a single X25519
	// header and age's 16-byte frame overhead fit within one MiB even at
	// the one-GiB plaintext ceiling. The separate plaintext bound is exact.
	spool.ciphertext = &privacyArchiveCipherWriter{ctx: ctx, sink: file, remaining: maximum + (1 << 20)}
	spool.writer, err = age.Encrypt(spool.ciphertext, key.Recipient())
	if err != nil || ctx.Err() != nil {
		return nil, spool.discard()
	}
	return spool, nil
}

// Open an unnamed private staging file before any payload is written. On a
// filesystem that cannot unlink a live handle, no payload is accepted.
func openDetachedPrivacyExportFile(ctx context.Context, root *os.Root) (*os.File, error) {
	if ctx == nil || root == nil {
		return nil, errPrivacyArchiveCipher
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, privacyArchiveCipherFailure(ctx)
	}
	name := "export-worker-" + rand.Text()
	file, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, privacyArchiveCipherFailure(ctx)
	}
	if err := root.Remove(name); err != nil {
		_ = file.Close()
		_ = root.Remove(name)
		return nil, privacyArchiveCipherFailure(ctx)
	}
	return file, nil
}

func (s *privacyExportWorkerSpool) Write(data []byte) (int, error) {
	if s == nil {
		return 0, errPrivacyArchiveCipher
	}
	if err := s.ctx.Err(); err != nil {
		_ = s.Close()
		return 0, err
	}
	if s.closed || s.opened {
		return 0, errPrivacyArchiveCipher
	}
	if uint64(len(data)) > s.maximum-s.written {
		return 0, s.discard()
	}
	n, err := s.writer.Write(data)
	if err != nil || n != len(data) || s.ctx.Err() != nil {
		return 0, s.discard()
	}
	s.written += uint64(n) // #nosec G115 -- Write never returns a negative count.
	return n, nil
}

// Open irrevocably ends writing and lends one forward-only decoded source.
// The source cannot rewind or close storage. Failed writes/finalization never
// expose a source, and denied repeated calls do not revoke the first source.
func (s *privacyExportWorkerSpool) Open() (io.Reader, error) {
	if s == nil {
		return nil, errPrivacyArchiveCipher
	}
	if err := s.ctx.Err(); err != nil {
		_ = s.Close()
		return nil, err
	}
	if s.closed || s.opened {
		return nil, errPrivacyArchiveCipher
	}
	s.opened = true
	if err := s.writer.Close(); err != nil || s.ctx.Err() != nil {
		return nil, s.discard()
	}
	s.writer = nil
	if _, err := s.file.Seek(0, io.SeekStart); err != nil {
		return nil, s.discard()
	}
	ciphertext := &privacyArchiveCipherReader{ctx: s.ctx, source: s.file, remaining: s.maximum + (1 << 20)}
	plaintext, err := age.Decrypt(ciphertext, s.key)
	if err != nil || s.ctx.Err() != nil {
		return nil, s.discard()
	}
	s.key = nil
	s.reader = &privacyArchiveCipherReader{ctx: s.ctx, source: plaintext, remaining: s.written}
	return &privacyExportWorkerSpoolSource{owner: s}, nil
}

// Close discards without finalizing, even when the fragment is incomplete.
// It irreversibly drops decoded/key state and closes the unlinked file.
func (s *privacyExportWorkerSpool) Close() error {
	if s == nil || s.closed {
		return nil
	}
	s.closed = true
	s.writer = nil
	s.reader = nil
	s.key = nil
	s.ciphertext = nil
	file := s.file
	s.file = nil
	if err := file.Close(); err != nil {
		return errPrivacyArchiveCipher
	}
	return nil
}

func (s *privacyExportWorkerSpool) discard() error {
	failure := privacyArchiveCipherFailure(s.ctx)
	_ = s.Close()
	return failure
}

type privacyExportWorkerSpoolSource struct {
	owner *privacyExportWorkerSpool
}

func (r *privacyExportWorkerSpoolSource) Read(data []byte) (int, error) {
	s := r.owner
	if err := s.ctx.Err(); err != nil {
		_ = s.Close()
		return 0, err
	}
	if s.closed {
		return 0, errPrivacyArchiveCipher
	}
	n, err := s.reader.Read(data)
	if s.ctx.Err() != nil {
		return 0, s.discard()
	}
	if n < 0 || n > len(data) || uint64(n) > s.written-s.read || err != nil && err != io.EOF {
		return 0, s.discard()
	}
	s.read += uint64(n)
	if err == io.EOF && s.read != s.written {
		return 0, s.discard()
	}
	return n, err
}
