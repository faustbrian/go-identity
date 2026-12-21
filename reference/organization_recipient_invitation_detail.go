package reference

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
	organization "github.com/faustbrian/go-organization"
)

// OrganizationRecipientInvitationDetailReader is the selected direct read
// profile of the existing invitation owner. It contains no independent stores,
// policy, credential or HTTP route. Its lifetime and tenant guard are borrowed
// from the composed graph.
type OrganizationRecipientInvitationDetailReader struct{ state *storeState }

// OrganizationRecipientInvitationDetails explicitly selects the exact recipient
// metadata reader from the configured native invitation owner. Selection
// performs no IO, enables no HTTP route and does not change owner-only Get.
func (f FeatureSet) OrganizationRecipientInvitationDetails() (*OrganizationRecipientInvitationDetailReader, error) {
	if err := organizationSelected(f.state, true); err != nil {
		return nil, err
	}
	return &OrganizationRecipientInvitationDetailReader{state: f.state}, nil
}

// GetMine returns one safe Invitation using the same bearer recipient,
// verified identifier and self-list authority as the existing ListMine. The
// original invitation owner performs all current-session and data rechecks.
func (f *OrganizationRecipientInvitationDetailReader) GetMine(ctx context.Context, r organization.InvitationGetMineRequest) (organization.Invitation, error) {
	if f == nil {
		return organization.Invitation{}, identity.UnavailableError{}
	}
	bounded, done, n, err := enterOrganization(ctx, f.state, r.Authentication.TenantID, true)
	if err != nil {
		return organization.Invitation{}, err
	}
	defer done()
	return n.invitations.GetMine(bounded, r)
}

func (OrganizationRecipientInvitationDetailReader) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.OrganizationRecipientInvitationDetailReader(redacted)")
}

func (OrganizationRecipientInvitationDetailReader) MarshalJSON() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}

func (OrganizationRecipientInvitationDetailReader) MarshalText() ([]byte, error) {
	return nil, organization.ErrSensitiveSerialization
}
