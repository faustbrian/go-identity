package reference

import (
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	scimorganization "github.com/faustbrian/go-scim/organization"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

// ManagedSCIMGroupRepairConfiguration borrows one preadmitted native SSO
// generation, exact Group/User/team mapping and original one-child Add batch.
// Supply the actual generation-bound DirectorySyncContributor and retain its
// source, primary and policy owners for the graph lifetime. Install their
// existing histories and admit the generation before selecting this profile.
// Reference admits no generation and creates no grants or alternate owner.
//
// The existing reconciliation route accepts only Apply, limit one and the
// initial empty cursor. Native parent Work requires the genuine present active
// membership and a missing, inactive or stale source contribution. Only the
// actual registered SSO child receipt/checkpoint permits Update1; protected
// preparation is not successful application. After an unknown outcome retry
// the same key, selector, mapping, generation, batch and predecessor. Local and
// different-source grants, identities and SCIM projections remain unchanged.
//
// Successive Group pages in one generation are separate selections: the next
// page selects its own one-Group mapping and an Add batch whose predecessor is
// the previous page's committed checkpoint, under a new key. To keep an earlier
// page's original result replayable after a later page advanced the
// generation, supply the contributor from ForGenerationWithRetainedGroupReplay;
// the ordinary ForGeneration contributor refuses that retry as unavailable.
// While the generation has a pending batch the retained retry is refused too;
// retry it with the same key and selector after that batch settles.
// Construction performs no I/O. Composition snapshots Mapping/Batch; callers
// must not mutate them concurrently with ComposeStores. User/Group withdrawals,
// scans, Group mutation and new HTTP routes are not selected.
type ManagedSCIMGroupRepairConfiguration struct {
	Mapping  scimorganization.DirectoryMappingConfig
	Original scimpg.ManagedConnectionGroupRepairConfig
}

func (ManagedSCIMGroupRepairConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.ManagedSCIMGroupRepairConfiguration(redacted)")
}
func (ManagedSCIMGroupRepairConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: managedSCIMConnectionReconcileField}
}
func (c ManagedSCIMGroupRepairConfiguration) MarshalText() ([]byte, error) {
	return c.MarshalJSON()
}

func selectManagedSCIMGroupRepair(native *scimpg.ManagedConnectionService, keys []session.CSRFKey, c *HTTPManagedSCIMConnectionReconcileConfiguration) (*scimpg.ManagedConnectionCookieReconciler, error) {
	if c.MembershipWithdrawal || c.GroupWithdrawal != nil {
		return nil, identity.InvalidInputError{Field: managedSCIMConnectionReconcileField}
	}
	selected := c.GroupRepair
	return scimpg.NewManagedConnectionCookieGroupMembershipRepairReconciler(native, keys, selected.Mapping, selected.Original)
}
