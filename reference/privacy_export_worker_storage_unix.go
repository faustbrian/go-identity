//go:build darwin || linux

package reference

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const localPrivacyExportStorageSupported = true

// installPreparedArchive accepts only the caller's exact reserved object.
// A restart with the same archive and wrapping version authenticates the
// existing ciphertext before acknowledging it; random encryption is used
// only for a new installation. Neither path publishes the primary job.
func (s *privacyArchiveFileStore) installPreparedArchive(ctx context.Context, staging *os.Root, id privacyArchiveObjectID,
	cipher *privacyArchiveCipher, binding privacyArchiveCipherBinding, archive *privacyExportPreparedArchive) (privacyArchiveObjectReceipt, error) {
	return s.completePreparedArchive(ctx, staging, id, cipher, binding, archive, privacyExportInstallOrRecover)
}

func (s *privacyArchiveFileStore) completePreparedArchive(ctx context.Context, staging *os.Root, id privacyArchiveObjectID,
	cipher *privacyArchiveCipher, binding privacyArchiveCipherBinding, archive *privacyExportPreparedArchive, mode privacyExportInstallMode) (privacyArchiveObjectReceipt, error) {
	var zero privacyArchiveObjectReceipt
	if !s.validErasure(ctx, id) || staging == nil || cipher == nil || archive == nil ||
		!binding.Snapshot.Valid() || !archive.snapshot.Valid() || binding.Snapshot.Record().Digest != archive.snapshot.Record().Digest ||
		binding.MaximumBytes == 0 || binding.MaximumBytes > archive.maximum || binding.KeyVersion == 0 {
		return zero, errPrivacyArchiveCipher
	}
	expected := privacyArchivePlaintext{Bytes: archive.archive.ByteLength, Digest: archive.archive.Digest}
	retained, size, err := s.openRetainedPreparedArchive(ctx, id, binding.MaximumBytes)
	if err != nil {
		return zero, err
	}
	if retained != nil {
		defer retained.Close()
		return s.recoverPreparedArchive(ctx, id, retained, size, cipher, binding, expected)
	}
	if mode == privacyExportRequireInstalled {
		return zero, errPrivacyArchiveObjectFence
	}

	ciphertext, err := openDetachedPrivacyExportFile(ctx, staging)
	if err != nil {
		return zero, err
	}
	defer ciphertext.Close()
	source, err := archive.Open()
	if err != nil {
		return zero, err
	}
	digest := sha256.New()
	if err := cipher.encrypt(ctx, io.MultiWriter(ciphertext, digest), source, binding, expected); err != nil {
		return zero, err
	}
	info, err := ciphertext.Stat()
	if err != nil || info.Size() <= 0 || uint64(info.Size()) > binding.MaximumBytes { // #nosec G115 -- the size is checked positive first.
		return zero, privacyArchiveCipherFailure(ctx)
	}
	receipt := privacyArchiveObjectReceipt{Bytes: uint64(info.Size())} // #nosec G115 -- the size was checked positive above.
	copy(receipt.Digest[:], digest.Sum(nil))
	if err := s.putWithErasureFence(ctx, id, ciphertext, receipt); err != nil {
		return zero, err
	}
	return receipt, nil
}

// Borrow a retained file descriptor without holding the object lock across
// authentication: unwrapping may dispatch external provider I/O.
func (s *privacyArchiveFileStore) openRetainedPreparedArchive(ctx context.Context, id privacyArchiveObjectID, maximum uint64) (*os.File, uint64, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	name := "object-" + string(id)
	gate, err := openPrivacyArchiveObjectGate(s.root, id, false)
	if errors.Is(err, os.ErrNotExist) {
		if _, statErr := s.root.Lstat(name); errors.Is(statErr, os.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, errPrivacyArchiveObjectFence
	}
	if err != nil {
		return nil, 0, err
	}
	defer gate.Close()
	closed, err := privacyArchiveObjectGateClosed(gate)
	if err != nil || closed {
		return nil, 0, errPrivacyArchiveObjectFence
	}
	file, err := s.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, errPrivacyArchiveFileStore
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() <= 0 || uint64(info.Size()) > maximum { // #nosec G115 -- the size is checked positive first.
		_ = file.Close()
		return nil, 0, errPrivacyArchiveFileStore
	}
	return file, uint64(info.Size()), nil // #nosec G115 -- the size was checked positive above.
}

func (s *privacyArchiveFileStore) recoverPreparedArchive(ctx context.Context, id privacyArchiveObjectID, file *os.File, size uint64,
	cipher *privacyArchiveCipher, binding privacyArchiveCipherBinding, expected privacyArchivePlaintext) (privacyArchiveObjectReceipt, error) {
	var zero privacyArchiveObjectReceipt
	digest := sha256.New()
	if err := cipher.decrypt(ctx, io.Discard, io.TeeReader(file, digest), binding, expected); err != nil {
		return zero, err
	}
	read, err := file.Seek(0, io.SeekCurrent)
	if err != nil || read < 0 || uint64(read) != size {
		return zero, privacyArchiveCipherFailure(ctx)
	}
	receipt := privacyArchiveObjectReceipt{Bytes: size}
	copy(receipt.Digest[:], digest.Sum(nil))

	// An erasure can close the fence while the provider authenticates the
	// file. Reacquire the fence, re-observe the exact installed bytes and
	// sync their directory without ever installing a replacement on recovery.
	gate, err := openPrivacyArchiveObjectGate(s.root, id, false)
	if err != nil {
		return zero, errPrivacyArchiveObjectFence
	}
	defer gate.Close()
	closed, err := privacyArchiveObjectGateClosed(gate)
	if err != nil || closed {
		return zero, errPrivacyArchiveObjectFence
	}
	local := privacyArchiveFileStore{root: s.root, syncDirectory: syncPrivacyArchiveDirectory}
	if err := local.observeInstalled(ctx, "object-"+string(id), receipt); err != nil {
		return zero, err
	}
	return receipt, nil
}
