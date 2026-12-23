package postgres

import (
	"context"

	authorization "github.com/faustbrian/go-authorization/v5"
)

// LockAdministrators implements AdminUserDeleteCatalog: it locks the catalog
// revision FOR UPDATE through w, requires rev to be current, and names the
// built-in platform.administrator role. An uninitialized catalog is
// identity.UnavailableError.
func (p *PlatformCatalog) LockAdministrators(ctx context.Context, w Work, rev authorization.Revision) (authorization.RoleID, error) {
	if err := p.lockRevision(ctx, w, rev, true); err != nil {
		return "", err
	}
	return PlatformAdministratorRoleID, nil
}
