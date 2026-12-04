//go:build darwin || linux

package reference

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"

	identity "github.com/faustbrian/go-identity"
	"golang.org/x/sys/unix"
)

var errPrivacyArchiveHoldFence = errors.New("reference: privacy archive hold fence unavailable or does not admit erasure")

type privacyArchiveHoldState struct {
	version uint64
	held    bool
}

const privacyArchiveHoldStateSize = 9

// recordErasureHold belongs to the trusted hold owner, not to an erasure
// attempt. Make a hold durable here before admitting it on the primary; only
// record an unheld version from acknowledged, committed primary evidence. An
// interrupted transition must deny deletion rather than recreate absent state.
func (s *privacyArchiveFileStore) recordErasureHold(ctx context.Context, tenant identity.TenantID, subject identity.UserID, version uint64, held bool) error {
	return s.updateErasureHold(ctx, tenant, subject, privacyArchiveHoldState{version: version, held: held}, nil)
}

// advanceErasureHold admits the closed command's exact predecessor or its
// already durable successor. A new placement can establish the first fence;
// release never creates missing state. The trusted caller still owns command
// authentication and the order relative to primary admission or commit.
func (s *privacyArchiveFileStore) advanceErasureHold(ctx context.Context, tenant identity.TenantID, subject identity.UserID, previousVersion uint64, held bool) error {
	if previousVersion == 0 || previousVersion == ^uint64(0) {
		return errPrivacyArchiveHoldFence
	}
	previous := privacyArchiveHoldState{version: previousVersion, held: !held}
	next := privacyArchiveHoldState{version: previousVersion + 1, held: held}
	return s.updateErasureHold(ctx, tenant, subject, next, &previous)
}

func (s *privacyArchiveFileStore) updateErasureHold(ctx context.Context, tenant identity.TenantID, subject identity.UserID, next privacyArchiveHoldState, previous *privacyArchiveHoldState) error {
	gate, err := s.erasureHoldGate(ctx, tenant, subject, next.version)
	if err != nil {
		return err
	}
	lock, err := openPrivacyArchiveErasureLock(s.root, gate)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := readPrivacyArchiveHoldState(s.root, gate)
	if err != nil && err != os.ErrNotExist {
		return err
	}
	if err == os.ErrNotExist && previous != nil && (previous.version != 1 || !next.held) {
		return errPrivacyArchiveHoldFence
	}
	if err == nil {
		switch {
		case next == current:
			// Confirm the previous rename even if its sync acknowledgement was lost.
			if syncPrivacyArchiveDirectory(s.root) != nil {
				return errPrivacyArchiveStoreOutcomeUnknown
			}
			return ctx.Err()
		case next.version <= current.version || previous != nil && current != *previous:
			return errPrivacyArchiveHoldFence
		}
	}
	return writePrivacyArchiveHoldState(ctx, s.root, gate, next)
}

// eraseWithHoldFence makes the last hold check and the local physical effect
// under one short subject guard. No primary transaction, caller callback, or
// detached I/O runs while the guard is held. The caller must provide only an
// already-denied object reserved for this exact subject.
func (s *privacyArchiveFileStore) eraseWithHoldFence(ctx context.Context, tenant identity.TenantID, subject identity.UserID, version uint64, id privacyArchiveObjectID) error {
	gate, err := s.erasureHoldGate(ctx, tenant, subject, version)
	if err != nil {
		return err
	}
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return errPrivacyArchiveHoldFence
	}
	lock, err := openPrivacyArchiveErasureLock(s.root, gate)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	state, err := readPrivacyArchiveHoldState(s.root, gate)
	if err != nil || state.held || state.version != version {
		return errPrivacyArchiveHoldFence
	}
	return s.eraseWithWriteFence(ctx, id)
}

func (s *privacyArchiveFileStore) erasureHoldGate(ctx context.Context, tenant identity.TenantID, subject identity.UserID, version uint64) (string, error) {
	if s == nil || s.root == nil || ctx == nil || version == 0 {
		return "", errPrivacyArchiveHoldFence
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	_, tenantErr := identity.ParseSubjectID(string(tenant))
	_, subjectErr := identity.ParseSubjectID(string(subject))
	if tenantErr != nil || subjectErr != nil {
		return "", errPrivacyArchiveHoldFence
	}
	name := sha256.Sum256([]byte("identity-archive-erasure-hold-v1\x00" + string(tenant) + "\x00" + string(subject)))
	return "hold-v1-" + hex.EncodeToString(name[:]), nil
}

func openPrivacyArchiveErasureLock(root *os.Root, gate string) (*os.File, error) {
	// Never unlink or replace the lock inode, including between adjacent hold
	// versions. All cooperating processes lock that same inode or fail closed.
	file, err := root.OpenFile(gate+".lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, errPrivacyArchiveHoldFence
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() != 0 ||
		unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		_ = file.Close()
		return nil, errPrivacyArchiveHoldFence
	}
	return file, nil
}

func readPrivacyArchiveHoldState(root *os.Root, gate string) (privacyArchiveHoldState, error) {
	var zero privacyArchiveHoldState
	file, err := root.OpenFile(gate+".state", os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return zero, os.ErrNotExist
	}
	if err != nil {
		return zero, errPrivacyArchiveHoldFence
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() != privacyArchiveHoldStateSize {
		return zero, errPrivacyArchiveHoldFence
	}
	var raw [privacyArchiveHoldStateSize]byte
	if _, err := io.ReadFull(file, raw[:]); err != nil || raw[8] > 1 {
		return zero, errPrivacyArchiveHoldFence
	}
	version := binary.BigEndian.Uint64(raw[:8])
	if version == 0 {
		return zero, errPrivacyArchiveHoldFence
	}
	return privacyArchiveHoldState{version: version, held: raw[8] == 1}, nil
}

func writePrivacyArchiveHoldState(ctx context.Context, root *os.Root, gate string, state privacyArchiveHoldState) error {
	var raw [privacyArchiveHoldStateSize]byte
	binary.BigEndian.PutUint64(raw[:8], state.version)
	if state.held {
		raw[8] = 1
	}
	// This single scratch name belongs to the held subject lock. A crashed
	// writer cannot accumulate intermediates or publish them as hold state.
	stage := gate + ".new"
	flags := os.O_CREATE | os.O_EXCL | os.O_WRONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK
	file, err := root.OpenFile(stage, flags, 0o600)
	if errors.Is(err, os.ErrExist) {
		info, inspectErr := root.Lstat(stage)
		if inspectErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || root.Remove(stage) != nil {
			return errPrivacyArchiveHoldFence
		}
		file, err = root.OpenFile(stage, flags, 0o600)
	}
	if err != nil {
		return errPrivacyArchiveHoldFence
	}
	removeStage := true
	defer func() {
		if removeStage {
			_ = root.Remove(stage)
		}
	}()
	_, writeErr := file.Write(raw[:])
	if writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if writeErr != nil || closeErr != nil {
		return errPrivacyArchiveHoldFence
	}
	if err := root.Rename(stage, gate+".state"); err != nil {
		return errPrivacyArchiveStoreOutcomeUnknown
	}
	removeStage = false
	if syncPrivacyArchiveDirectory(root) != nil || ctx.Err() != nil {
		return errors.Join(ctx.Err(), errPrivacyArchiveStoreOutcomeUnknown)
	}
	return nil
}
