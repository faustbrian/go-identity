//go:build darwin || linux

package reference

import (
	"context"
	"os"

	identity "github.com/faustbrian/go-identity"
)

// initializeInitialUnheld is only for the composed service's exact primary
// proof of a pending, expired archive with unheld version 1 and no attempt.
// It cannot recover lost later hold history or grant an erasure effect.
func (s *localPrivacyArchiveErasureStorage) initializeInitialUnheld(ctx context.Context, tenant identity.TenantID, subject identity.UserID) error {
	if s == nil || s.archives == nil || s.archives.syncDirectory == nil {
		return errPrivacyArchiveHoldFence
	}
	gate, err := s.archives.erasureHoldGate(ctx, tenant, subject, 1)
	if err != nil {
		return err
	}
	lock, err := openPrivacyArchiveErasureLock(s.archives.root, gate)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if err := ctx.Err(); err != nil {
		return err
	}
	initial := privacyArchiveHoldState{version: 1}
	current, err := readPrivacyArchiveHoldState(s.archives.root, gate)
	if err == os.ErrNotExist {
		return writePrivacyArchiveHoldState(ctx, s.archives.root, gate, initial)
	}
	if err != nil || current != initial {
		return errPrivacyArchiveHoldFence
	}
	// An exact retry must confirm durability after a lost sync acknowledgement.
	return s.archives.acknowledgeInstall(ctx)
}
