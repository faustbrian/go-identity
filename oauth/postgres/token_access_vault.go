package postgres

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
)

// This private projection is not account admission. Its native caller must hold
// current account/profile/version authority and recheck it before disclosure.
// now is that caller's pre-open instant, not a new token expiry or authority TTL.
func (s *LinkService) useStoredProviderAccess(ctx context.Context, current rpPreparedTokenSet, heldScopes []string, now time.Time, use func(context.Context, []byte) error) (err error) {
	defer func() {
		if recover() != nil {
			err = rpTokenVaultFailure(ctx, true)
		}
	}()
	if ctx == nil || use == nil || !rpUTCTime(now) {
		return identity.InvalidInputError{Field: "oauth_token_access"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if !rpTokenVaultScopes(heldScopes) || !slices.IsSorted(heldScopes) {
		return identity.ForbiddenError{}
	}
	if current.AccessExpiresAt.IsZero() || !now.Before(current.AccessExpiresAt) || now.Before(current.ReceivedAt) {
		return identity.ForbiddenError{}
	}
	plain, access, _, _, err := s.openStoredProviderTokenFrame(ctx, current)
	defer clear(plain)
	if err != nil {
		return err
	}
	// V2 RequestedScopes preserves refresh-grant authority, not the current
	// access token's scope (RFC 6749 sections 5.1 and 6). Preserve AAD order.
	actualScopes := slices.Clone(current.GrantedScopes)
	slices.Sort(actualScopes)
	if !slices.Equal(heldScopes, actualScopes) {
		return identity.ForbiddenError{}
	}
	borrowed := make([]byte, len(access))
	defer clear(borrowed)
	copy(borrowed, access)
	clear(plain)
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	if err := use(ctx, borrowed); err != nil {
		return err
	}
	return identity.CallerCause(ctx)
}
