package impersonationpostgres

import (
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
)

type inventoryFilter struct {
	actorID, targetID identity.UserID
}

func (f inventoryFilter) selected() bool { return f.actorID != "" || f.targetID != "" }

func (f inventoryFilter) validate(tenant identity.TenantID) error {
	if f.actorID != "" && f.targetID != "" {
		return impersonation.ErrInvalidInput
	}
	id := f.actorID
	if id == "" {
		id = f.targetID
	}
	if id == "" {
		return nil
	}
	if !validStorageID(string(id)) {
		return impersonation.ErrInvalidInput
	}
	if _, err := impersonation.NewActor(tenant, id); err != nil {
		return impersonation.ErrInvalidInput
	}
	return nil
}
