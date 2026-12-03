package reference

import (
	"context"
	"errors"
	"os"

	identity "github.com/faustbrian/go-identity"
)

// erase owns only filesystem I/O. The trusted caller must first commit download
// denial and the erasure operation's custody, and exclude all writers for this
// never-reused ID. Both names belong to that reservation, including incomplete
// staging bytes for which no ciphertext receipt was ever produced.
func (s *privacyArchiveFileStore) erase(ctx context.Context, id privacyArchiveObjectID) error {
	if !s.validErasure(ctx, id) {
		return errPrivacyArchiveFileStore
	}
	names, err := s.erasureNames(ctx, id)
	if err != nil {
		return err
	}

	attempted := false
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			if attempted {
				return errors.Join(err, errPrivacyArchiveStoreOutcomeUnknown)
			}
			return err
		}
		attempted = true
		if err := s.root.Remove(name); err != nil {
			return errors.Join(ctx.Err(), errPrivacyArchiveStoreOutcomeUnknown)
		}
	}

	erased, err := s.observeErased(ctx, id)
	if err != nil {
		if attempted {
			return errors.Join(err, errPrivacyArchiveStoreOutcomeUnknown)
		}
		return err
	}
	if !erased {
		return errPrivacyArchiveStoreOutcomeUnknown
	}
	return nil
}

// observeErased proves absence only in the isolated local-root profile described
// by erase. Not-found is not a portable external-provider deletion receipt.
// Syncing even already-absent names recovers a prior lost delete acknowledgement.
func (s *privacyArchiveFileStore) observeErased(ctx context.Context, id privacyArchiveObjectID) (bool, error) {
	if !s.validErasure(ctx, id) {
		return false, errPrivacyArchiveFileStore
	}
	names, err := s.erasureNames(ctx, id)
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, errPrivacyArchiveStoreOutcomeUnknown
	}
	if len(names) != 0 {
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := s.syncDirectory(s.root); err != nil {
		return false, errors.Join(ctx.Err(), errPrivacyArchiveStoreOutcomeUnknown)
	}
	if err := ctx.Err(); err != nil {
		return false, errors.Join(err, errPrivacyArchiveStoreOutcomeUnknown)
	}

	// A contradictory observation must not turn a lost acknowledgement into
	// success, even though the required caller profile excludes other writers.
	names, err = s.erasureNames(ctx, id)
	if err != nil || len(names) != 0 || ctx.Err() != nil {
		return false, errors.Join(ctx.Err(), errPrivacyArchiveStoreOutcomeUnknown)
	}
	return true, nil
}

func (s *privacyArchiveFileStore) validErasure(ctx context.Context, id privacyArchiveObjectID) bool {
	if s == nil || s.root == nil || s.syncDirectory == nil || ctx == nil {
		return false
	}
	_, err := identity.ParseCommandID(string(id))
	return err == nil
}

// erasureNames inspects both canonical entries before its caller can remove
// either. Lstat refuses symlinks without following them; no content is opened.
func (s *privacyArchiveFileStore) erasureNames(ctx context.Context, id privacyArchiveObjectID) ([]string, error) {
	names := make([]string, 0, 2)
	for _, prefix := range []string{"stage-", "object-"} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := prefix + string(id)
		info, err := s.root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
			return nil, errPrivacyArchiveFileStore
		}
		names = append(names, name)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return names, nil
}
