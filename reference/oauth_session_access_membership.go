package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	"github.com/faustbrian/go-identity/password"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	organization "github.com/faustbrian/go-organization"
)

// OAuthMembershipSessionAccessConfiguration explicitly binds the existing
// private session-JWT profile to one trusted organization and configured public
// client. The genuine password bearer must have selected that organization.
// SessionAccess.EnableHTTP must be false: the existing private HTTP profile
// uses cookie/CSRF custody, which the native membership owner does not accept.
type OAuthMembershipSessionAccessConfiguration struct {
	SessionAccess  OAuthSessionAccessConfiguration
	OrganizationID organization.ID
}

// Format redacts native key and deployment custody.
func (OAuthMembershipSessionAccessConfiguration) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("reference.OAuthMembershipSessionAccessConfiguration(redacted)"))
}

// MarshalJSON rejects implicit export of deployment custody.
func (OAuthMembershipSessionAccessConfiguration) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

// MarshalText rejects implicit export of deployment custody.
func (OAuthMembershipSessionAccessConfiguration) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

// ComposeStoresWithOAuthMembershipSessionAccess selects native member-bound
// human JWT issuance without changing the ordinary session profile or mounting
// HTTP routes. Apply the complete selected native history before initialization.
// Construction performs no database or network work.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServer).
func ComposeStoresWithOAuthMembershipSessionAccess(c StoreConfiguration, d ReferenceDependencies, selection OAuthMembershipSessionAccessConfiguration) (StoreSet, error) {
	if selection.SessionAccess.EnableHTTP || c.OTP == nil || c.Delivery == nil || c.Session == nil || c.PasswordSignin == nil || c.DurableAdmission == nil ||
		c.OAuthDevice != nil || c.OAuthWorkload != nil || c.OAuthConfidentialOIDC != nil || c.OAuthPublicOIDC != nil || c.OAuthUserAPIKeyExchange != nil ||
		c.OAuthOrganizationAPIKeyExchange != nil || c.RetainOAuthOrganizationAPIKeyExchangeHistorySchema != "" ||
		c.ProviderDiscovery != nil || c.Passkey != nil && c.Passkey.Standalone != nil {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_oauth_membership_session_access"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oauthSessionAccess: &selection.SessionAccess, oauthSessionAccessMembership: &selection})
}

func validateOAuthMembershipSessionAccess(c StoreConfiguration, organizations *organizationState, selection *OAuthMembershipSessionAccessConfiguration) error {
	if selection == nil {
		return nil
	}
	query := organization.CredentialAuthorityQuery{TenantID: selection.SessionAccess.TenantID, OrganizationID: selection.OrganizationID}
	if query.Validate() != nil || selection.SessionAccess.EnableHTTP || c.Organization == nil || !c.Organization.ActiveSelection ||
		organizations == nil || organizations.repository == nil || !organizations.activeSelection ||
		c.PasswordSignin == nil || c.PasswordSignin.Native.Transport != password.BearerSignin {
		return identity.InvalidInputError{Field: "reference_oauth_membership_session_access"}
	}
	return nil
}

func newOAuthMembershipSessionAccessVerifier(access *oauthpg.SessionAccessService, verification oauth.ResourceVerificationConfig, selected organization.ID) (*oauth.HumanMembershipResourceVerifier, error) {
	policy := oauth.HumanMembershipResourceVerificationConfig{Verification: verification, OrganizationID: apikey.OrganizationID(selected)}
	reader, err := oauthpg.NewHumanMembershipSessionAccessResourceReader(access, policy)
	if err != nil {
		return nil, err
	}
	return oauth.NewSessionAccessHumanMembershipResourceVerifier(policy, reader)
}

// OAuthMembershipSessionAccess is a graph-lifetime-bound native handle. Consent
// and signing continue through OAuthSessionAccess; this handle supplies only the
// explicit member proof, its one-use exchange and typed membership verification.
type OAuthMembershipSessionAccess struct{ state *storeState }

// OAuthMembershipSessionAccess returns the explicitly selected member profile.
// The ordinary session profile never acquires membership authority by inference.
func (f FeatureSet) OAuthMembershipSessionAccess() (OAuthMembershipSessionAccess, error) {
	if f.state == nil || f.state.features == nil || f.state.features.oauthSessionAccess == nil || f.state.features.oauthSessionAccess.membershipVerify == nil {
		return OAuthMembershipSessionAccess{}, identity.UnavailableError{}
	}
	return OAuthMembershipSessionAccess{state: f.state}, nil
}

func (a OAuthMembershipSessionAccess) enter(ctx context.Context) (context.Context, func(), *oauthSessionAccessState, error) {
	work, done, n, err := (OAuthSessionAccess{state: a.state}).enter(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	if n == nil || n.membershipVerify == nil {
		done()
		return nil, nil, nil, identity.UnavailableError{}
	}
	return work, done, n, nil
}

// Prepare commits a native one-use proof for the current real selected member.
// The caller supplies the original bearer; cookie/CSRF custody is rejected.
func (a OAuthMembershipSessionAccess) Prepare(ctx context.Context, r oauthpg.SessionAccessProofRequest) (oauthpg.SessionAccessProofResult, error) {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return oauthpg.SessionAccessProofResult{}, err
	}
	defer done()
	if r.TenantID != n.tenant {
		return oauthpg.SessionAccessProofResult{}, oauth.ErrAccessDenied
	}
	return n.proofs.Prepare(work, r)
}

// SessionToken consumes the original proof under current native member/session
// authority. Native replay returns completion only, never another credential.
func (a OAuthMembershipSessionAccess) SessionToken(ctx context.Context, r oauthpg.SessionTokenRequest) (oauthpg.SessionTokenResult, error) {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return oauthpg.SessionTokenResult{}, err
	}
	defer done()
	if r.TenantID != n.tenant {
		return oauthpg.SessionTokenResult{}, oauth.ErrAccessDenied
	}
	return n.access.SessionToken(work, r)
}

// Verify authenticates the original human/member JWT for the caller's required
// scope. Native caching retains the first authority deadline without renewal;
// application-specific business authorization remains the caller's concern.
func (a OAuthMembershipSessionAccess) Verify(ctx context.Context, r oauth.ResourceVerifyRequest) (oauth.HumanMembershipResourcePrincipal, error) {
	work, done, n, err := a.enter(ctx)
	if err != nil {
		return oauth.HumanMembershipResourcePrincipal{}, err
	}
	defer done()
	return n.membershipVerify.Verify(work, r)
}
