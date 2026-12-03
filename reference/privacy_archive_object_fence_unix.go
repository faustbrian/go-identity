//go:build darwin || linux

package reference

import (
	"context"
	"errors"
	"io"
	"os"

	identity "github.com/faustbrian/go-identity"
	"golang.org/x/sys/unix"
)

var errPrivacyArchiveObjectFence = errors.New("reference: privacy archive object fence unavailable or closed")

const privacyArchiveWriteClosed byte = 1

// putWithErasureFence installs only from a complete, private local ciphertext
// file. Callers must already own the primary reservation and keep the source
// unchanged until return. No caller-supplied I/O runs with the object locked.
func (s *privacyArchiveFileStore) putWithErasureFence(ctx context.Context, id privacyArchiveObjectID, source *os.File, expected privacyArchiveObjectReceipt) error {
	if !s.validObject(ctx, id, expected) || source == nil {
		return errPrivacyArchiveFileStore
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := source.Stat()
	if err != nil || !matchesPrivacyArchiveFile(info, expected) {
		return errPrivacyArchiveFileStore
	}
	gate, err := openPrivacyArchiveObjectGate(s.root, id, true)
	if err != nil {
		return err
	}
	defer func() { _ = gate.Close() }()
	closed, err := privacyArchiveObjectGateClosed(gate)
	if err != nil || closed {
		return errPrivacyArchiveObjectFence
	}
	local := privacyArchiveFileStore{root: s.root, syncDirectory: syncPrivacyArchiveDirectory}
	return local.put(ctx, id, io.NewSectionReader(source, 0, info.Size()), expected)
}

// eraseWithWriteFence requires the caller to hold the subject's valid
// unheld-version fence. Close writing durably before unlinking, including
// when no archive installation ever completed. Never reopen on retry.
func (s *privacyArchiveFileStore) eraseWithWriteFence(ctx context.Context, id privacyArchiveObjectID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	gate, err := openPrivacyArchiveObjectGate(s.root, id, true)
	if err != nil {
		return err
	}
	defer func() { _ = gate.Close() }()
	closed, err := privacyArchiveObjectGateClosed(gate)
	if err != nil {
		return err
	}
	if !closed {
		if n, err := gate.WriteAt([]byte{privacyArchiveWriteClosed}, 0); err != nil || n != 1 {
			return errPrivacyArchiveStoreOutcomeUnknown
		}
	}
	if gate.Sync() != nil || syncPrivacyArchiveDirectory(s.root) != nil || ctx.Err() != nil {
		return errors.Join(ctx.Err(), errPrivacyArchiveStoreOutcomeUnknown)
	}
	local := privacyArchiveFileStore{root: s.root, syncDirectory: syncPrivacyArchiveDirectory}
	return local.erase(ctx, id)
}

// observeErasedWithWriteFence acknowledges only absence behind permanent
// write denial. Absence of the gate or an open gate is not erasure evidence.
// It neither closes the gate nor changes hold state or any archive names.
func (s *privacyArchiveFileStore) observeErasedWithWriteFence(ctx context.Context, id privacyArchiveObjectID) (bool, error) {
	if !s.validErasure(ctx, id) {
		return false, errPrivacyArchiveObjectFence
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	gate, err := openPrivacyArchiveObjectGate(s.root, id, false)
	if err == os.ErrNotExist {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = gate.Close() }()
	closed, err := privacyArchiveObjectGateClosed(gate)
	if err != nil || !closed {
		return false, err
	}
	if gate.Sync() != nil {
		return false, errPrivacyArchiveStoreOutcomeUnknown
	}
	local := privacyArchiveFileStore{root: s.root, syncDirectory: syncPrivacyArchiveDirectory}
	return local.observeErased(ctx, id)
}

// The closed marker lives on the lock's own inode. Never unlink or rename
// this inode: an old waiter and a new process must lock the same object.
func openPrivacyArchiveObjectGate(root *os.Root, id privacyArchiveObjectID, create bool) (*os.File, error) {
	if _, err := identity.ParseCommandID(string(id)); err != nil || root == nil {
		return nil, errPrivacyArchiveObjectFence
	}
	flags := os.O_RDWR | unix.O_NOFOLLOW | unix.O_NONBLOCK
	if create {
		flags |= os.O_CREATE
	}
	gate, err := root.OpenFile("archive-write-v1-"+string(id), flags, 0o600)
	if !create && errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, errPrivacyArchiveObjectFence
	}
	info, err := gate.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || unix.Flock(int(gate.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = gate.Close()
		return nil, errPrivacyArchiveObjectFence
	}
	return gate, nil
}

func privacyArchiveObjectGateClosed(gate *os.File) (bool, error) {
	info, err := gate.Stat()
	if err != nil {
		return false, errPrivacyArchiveObjectFence
	}
	switch info.Size() {
	case 0:
		return false, nil
	case 1:
		var marker [1]byte
		if n, err := gate.ReadAt(marker[:], 0); err == nil && n == 1 && marker[0] == privacyArchiveWriteClosed {
			return true, nil
		}
	}
	return false, errPrivacyArchiveObjectFence
}
