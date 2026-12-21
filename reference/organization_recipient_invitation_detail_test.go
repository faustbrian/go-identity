package reference

import (
	"context"
	"testing"

	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// Test selection from the existing configured organization owner, without
// constructing a second graph or any authentication/issuance fixture.
func TestOrganizationRecipientInvitationDetailSelectsExistingOwner(t *testing.T) {
	state := &storeState{features: &featureState{composed: true, organization: &organizationState{invitations: &organizationpg.InvitationService{}}}}
	reader, err := (FeatureSet{state: state}).OrganizationRecipientInvitationDetails()
	if err != nil || reader.state != state {
		t.Fatal("recipient detail reader did not borrow the existing selected graph", err)
	}
	// This is a typed direct consumer selection check, not an authenticated
	// runtime read. The core and native suites establish metadata behavior.
	var _ interface {
		GetMine(context.Context, organization.InvitationGetMineRequest) (organization.Invitation, error)
	} = reader
}
