package reference

import (
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

// ManagedSCIMGroupWithdrawalConfiguration borrows one preadmitted native SSO
// generation's exact Group/User/team mapping and original removal batch. Supply
// the public generation-bound native DirectorySyncContributor, with its source,
// primary and policy owners retained for the graph's lifetime. Install those
// existing SSO/team histories and admit the generation before selecting this
// profile; Reference creates neither grants nor a substitute sync owner.
//
// The existing reconciliation route accepts only Apply, limit one and the initial
// empty cursor for this selection. The native SCIM parent retains original
// cookie/key/candidate custody, while the actual SSO registered service-account
// child owns grant authority and checkpoint recovery. Unknown outcomes require
// the same key, selector, generation, batch and predecessor, not a new child.
// No Group add/update, scan, next-page cursor, role or identity change is enabled.
// Construction performs no I/O. Mapping/batch are snapshotted during composition;
// do not mutate them concurrently with ComposeStores.
type ManagedSCIMGroupWithdrawalConfiguration struct {
	Mapping  scimorganization.DirectoryMappingConfig
	Original scimpg.ManagedConnectionGroupWithdrawalConfig
}

func (ManagedSCIMGroupWithdrawalConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.ManagedSCIMGroupWithdrawalConfiguration(redacted)")
}
func (ManagedSCIMGroupWithdrawalConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: managedSCIMConnectionReconcileField}
}
func (c ManagedSCIMGroupWithdrawalConfiguration) MarshalText() ([]byte, error) {
	return c.MarshalJSON()
}

func selectManagedSCIMConnectionReconciler(native *scimpg.ManagedConnectionService, keys []session.CSRFKey, c *HTTPManagedSCIMConnectionReconcileConfiguration) (*scimpg.ManagedConnectionCookieReconciler, error) {
	if c.GroupRepair != nil {
		return selectManagedSCIMGroupRepair(native, keys, c)
	}
	if c.GroupWithdrawal != nil {
		if c.MembershipWithdrawal {
			return nil, identity.InvalidInputError{Field: managedSCIMConnectionReconcileField}
		}
		selected := c.GroupWithdrawal
		return scimpg.NewManagedConnectionCookieGroupMembershipWithdrawalReconciler(native, keys, selected.Mapping, selected.Original)
	}
	if c.MembershipWithdrawal {
		return scimpg.NewManagedConnectionCookieMembershipWithdrawalReconciler(native, keys)
	}
	return scimpg.NewManagedConnectionCookieReconciler(native, keys)
}
