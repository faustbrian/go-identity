package reference

import (
	"context"
	"errors"
	"io"
	"os"

	identity "github.com/faustbrian/go-identity"
)

// errPrivacyArchiveStoreOutcomeUnknown means storage or its cleanup might
// already have taken effect. Keep the original object ID for reconciliation;
// neither a retry nor a file on disk establishes download authority.
var errPrivacyArchiveStoreOutcomeUnknown = errors.New("reference: privacy archive file store outcome unknown")

var errPrivacyArchiveFileStore = errors.New("reference: invalid or unavailable privacy archive file")

type privacyArchiveObjectID string

// privacyArchiveObjectReceipt covers the ciphertext, not the plaintext or
// the identity job's sealed manifest.
type privacyArchiveObjectReceipt struct {
	Bytes  uint64
	Digest [32]byte
}

type privacyArchiveFileStore struct {
	root          *os.Root
	syncDirectory func(*os.Root) error
}

// newPrivacyArchiveFileStore borrows a private root, which the caller must keep
// available and inaccessible to other writers. The syncing seam is solely for
// local filesystem acknowledgement, not for granting or changing job authority.
func newPrivacyArchiveFileStore(root *os.Root, syncDirectory func(*os.Root) error) (*privacyArchiveFileStore, error) {
	if root == nil {
		return nil, errPrivacyArchiveFileStore
	}
	info, err := root.Stat(".")
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errPrivacyArchiveFileStore
	}
	if syncDirectory == nil {
		syncDirectory = syncPrivacyArchiveDirectory
	}
	return &privacyArchiveFileStore{root: root, syncDirectory: syncDirectory}, nil
}

func syncPrivacyArchiveDirectory(root *os.Root) error {
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}

// put is the local installation primitive. Worker callers must use
// putWithErasureFence so an erased reservation cannot be recreated.
// It installs already encrypted content under one opaque ID with no overwrite.
// The staging name is derived from the same ID so it remains addressable in
// recovery. A staging-only conflict remains unknown; an exact installed object
// may be re-acknowledged without consuming or closing the supplied stream.
func (s *privacyArchiveFileStore) put(ctx context.Context, id privacyArchiveObjectID, source io.Reader, expected privacyArchiveObjectReceipt) (err error) {
	if !s.validObject(ctx, id, expected) || source == nil {
		return errPrivacyArchiveFileStore
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	name := "object-" + string(id)
	if existing, err := s.openVerified(ctx, name, expected); err == nil {
		return s.acknowledgeExisting(ctx, existing)
	} else if err != os.ErrNotExist {
		return err
	}
	stage := "stage-" + string(id)
	file, err := s.root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if !errors.Is(err, os.ErrExist) {
			return errPrivacyArchiveFileStore
		}
		return s.observeInstalled(ctx, name, expected)
	}
	removeStage := true
	defer func() {
		if removeStage {
			if cleanupErr := s.root.Remove(stage); cleanupErr != nil && !errors.Is(cleanupErr, os.ErrNotExist) {
				err = errors.Join(err, errPrivacyArchiveStoreOutcomeUnknown)
			}
		}
	}()
	copyErr := copyPrivacyArchivePlaintext(ctx, file, source, privacyArchivePlaintext(expected))
	if copyErr == nil {
		copyErr = file.Sync()
	}
	closeErr := file.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	if copyErr != nil || closeErr != nil {
		return errPrivacyArchiveFileStore
	}
	linkErr := s.root.Link(stage, name)
	if linkErr != nil && !errors.Is(linkErr, os.ErrExist) {
		return errPrivacyArchiveStoreOutcomeUnknown
	}
	// Link is the local effect boundary. Never undo the installed name on a
	// failed unlink, lost sync acknowledgement or subsequent cancellation.
	if err := s.root.Remove(stage); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errPrivacyArchiveStoreOutcomeUnknown
	}
	removeStage = false
	if linkErr != nil {
		return s.observeInstalled(ctx, name, expected)
	}
	return s.acknowledgeInstall(ctx)
}

func (s *privacyArchiveFileStore) acknowledgeExisting(ctx context.Context, file *os.File) error {
	if err := file.Close(); err != nil {
		return errPrivacyArchiveStoreOutcomeUnknown
	}
	return s.acknowledgeInstall(ctx)
}

func (s *privacyArchiveFileStore) observeInstalled(ctx context.Context, name string, expected privacyArchiveObjectReceipt) error {
	file, err := s.openVerified(ctx, name, expected)
	if err != nil {
		return errors.Join(ctx.Err(), errPrivacyArchiveStoreOutcomeUnknown)
	}
	return s.acknowledgeExisting(ctx, file)
}

func (s *privacyArchiveFileStore) acknowledgeInstall(ctx context.Context) error {
	if ctx.Err() != nil || s.syncDirectory(s.root) != nil || ctx.Err() != nil {
		return errors.Join(ctx.Err(), errPrivacyArchiveStoreOutcomeUnknown)
	}
	return nil
}

// open verifies the closed ciphertext length/digest before returning a private
// read-only file at its beginning. The caller owns its close and must still
// obtain current job authority and authenticate the archive against the sealed
// manifest before releasing any plaintext.
func (s *privacyArchiveFileStore) open(ctx context.Context, id privacyArchiveObjectID, expected privacyArchiveObjectReceipt) (io.ReadCloser, error) {
	if !s.validObject(ctx, id, expected) {
		return nil, errPrivacyArchiveFileStore
	}
	file, err := s.openVerified(ctx, "object-"+string(id), expected)
	if err != nil {
		if err == os.ErrNotExist {
			return nil, errPrivacyArchiveFileStore
		}
		return nil, err
	}
	return file, nil
}

func (s *privacyArchiveFileStore) validObject(ctx context.Context, id privacyArchiveObjectID, expected privacyArchiveObjectReceipt) bool {
	if s == nil || s.root == nil || s.syncDirectory == nil || ctx == nil || expected.Bytes == 0 || expected.Bytes > privacyArchiveMaximum || expected.Digest == ([32]byte{}) {
		return false
	}
	_, err := identity.ParseCommandID(string(id))
	return err == nil
}

func (s *privacyArchiveFileStore) openVerified(ctx context.Context, name string, expected privacyArchiveObjectReceipt) (_ *os.File, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	before, err := s.root.Lstat(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil || !matchesPrivacyArchiveFile(before, expected) {
		return nil, errPrivacyArchiveFileStore
	}
	file, err := s.root.Open(name)
	if err != nil {
		return nil, errPrivacyArchiveFileStore
	}
	defer func() {
		if err != nil {
			_ = file.Close()
		}
	}()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) || !matchesPrivacyArchiveFile(opened, expected) {
		return nil, errPrivacyArchiveFileStore
	}
	if err := copyPrivacyArchivePlaintext(ctx, io.Discard, file, privacyArchivePlaintext(expected)); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errPrivacyArchiveFileStore
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, errPrivacyArchiveFileStore
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return file, nil
}

func matchesPrivacyArchiveFile(info os.FileInfo, expected privacyArchiveObjectReceipt) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o077 == 0 && info.Size() > 0 && uint64(info.Size()) == expected.Bytes // #nosec G115 -- the size is checked positive first.
}
