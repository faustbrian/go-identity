package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
)

// ComposeStoresWithOrganizationMFAPasswordInvitationReads adds the Go-only
// recipient invitation reader to a graph with the ordinary invitation owner.
// It uses the owner's existing primary, policy and password session profile.
// A separately enabled MFA issuer must use the same directory and native
// session authority. Install its session and MFA histories before reading.
// This selection does not enable MFA issuance or add an HTTP route.
func ComposeStoresWithOrganizationMFAPasswordInvitationReads(c StoreConfiguration, d ReferenceDependencies) (StoreSet, error) {
	if c.Organization == nil || c.Organization.Invitations == nil || c.Session == nil || c.PasswordSignin == nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_organization_mfa_invitations"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{organizationMFAInvitations: true})
}

func selectOrganizationMFAInvitations(c StoreConfiguration, n *organizationState) error {
	if n == nil || n.invitations == nil {
		return identity.InvalidInputError{Field: "reference_organization_mfa_invitations"}
	}
	native := c.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	reader, err := n.invitations.WithMFAPasswordListMine(sessionpg.SessionServiceConfig{
		Repository: native.Execution.Repository,
		Profile:    c.PasswordSignin.Native.Profile,
		Validation: validation,
	})
	if err != nil {
		return err
	}
	n.mfaInvitations = reader
	return nil
}

// ListOwnMFAPasswordOrganizationInvitations returns a bounded page for the
// original completed password/MFA cookie recipient. It does not require or
// create membership and never returns invitation credentials.
func (f FeatureSet) ListOwnMFAPasswordOrganizationInvitations(ctx context.Context, r organization.MFAPasswordInvitationListMineRequest) (organization.InvitationListMineResult, error) {
	bounded, done, n, err := enterOrganization(ctx, f.state, r.TenantID, true)
	if err != nil {
		return organization.InvitationListMineResult{}, err
	}
	defer done()
	if n.mfaInvitations == nil {
		return organization.InvitationListMineResult{}, identity.UnavailableError{}
	}
	return n.mfaInvitations.ListMine(bounded, r)
}
