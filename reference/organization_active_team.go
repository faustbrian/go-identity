package reference

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// Reuse the native password reader with the graph's already validated issuer,
// repository, lookup keys and clock. Do not select organization-scoped browser
// admission or try the shared reader's other authentication profiles on denial.
func composeOrganizationActiveTeam(c StoreConfiguration, d ReferenceDependencies, profile sessionpg.IdentifierAdmissionConfig) (*session.SessionService, *organizationpg.ActiveTeamConfig, error) {
	if c.Organization == nil || !c.Organization.ActiveTeamSelection {
		return nil, nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_organization_active_team"}
	if c.Session == nil || c.PasswordSignin == nil || c.PasswordSignin.Native.Transport != password.CookieSignin || c.PasswordSignin.Native.CSRFKey.Version() == 0 || c.Organization.Core.Teams.MaximumTeams == 0 {
		return nil, nil, invalid
	}
	native := c.Session.Native
	validation := native.Validation
	validation.Clock = native.Execution.Clock
	var reader *session.SessionService
	var err error
	if c.PasswordSignin.MFA != nil {
		// A password/TOTP graph also reads completed TOTP cookie sessions; the
		// team selection Work fences their factor beside the password.
		reader, err = sessionpg.NewSelectedSessionService(d.PostgreSQL, sessionpg.SelectedSessionServiceConfig{
			Repository: native.Execution.Repository, Validation: validation,
			Admission: sessionpg.SelectedSessionAdmissionConfig{SingleFactor: sessionpg.SingleFactorSessionAdmissionConfig{Verified: &profile}, MFAPassword: &profile},
		})
	} else {
		reader, err = sessionpg.NewSessionService(d.PostgreSQL, sessionpg.SessionServiceConfig{
			Repository: native.Execution.Repository, Profile: profile, Validation: validation,
		})
	}
	if err != nil {
		return nil, nil, invalid
	}
	return reader, &organizationpg.ActiveTeamConfig{CSRFKey: c.PasswordSignin.Native.CSRFKey}, nil
}

// TeamActiveSet changes only the original session's non-authorizing preference.
// Native cookie/CSRF admission precedes the caller's once-only shared safe-rate
// callback. Matching keys reconcile once and disclose the current preference;
// neither original command execution nor session validity is renewed.
func (f *OrganizationService) TeamActiveSet(ctx context.Context, request organization.TeamActiveSetRequest, clientIP string, admit func(context.Context, identity.UserID) error) (organization.TeamActiveSetResult, error) {
	if f == nil {
		return organization.TeamActiveSetResult{}, identity.UnavailableError{}
	}
	bounded, done, native, err := enterOrganization(ctx, f.state, request.Authentication.TenantID, false)
	if err != nil {
		return organization.TeamActiveSetResult{}, err
	}
	defer done()
	if native.teamSelectionSessions == nil {
		return organization.TeamActiveSetResult{}, organization.ErrForbidden
	}
	return native.operations.TeamActiveSet(bounded, request, clientIP, admit)
}

type organizationActiveTeamHTTPState struct {
	cookie  session.CookiePolicy
	origins []identityhttp.Origin
	now     func() time.Time
}

func composeOrganizationActiveTeamHTTP(c StoreConfiguration, owner *organizationState) (*organizationActiveTeamHTTPState, error) {
	if c.HTTPOrganization == nil || !c.HTTPOrganization.ActiveTeamSet {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_organization_active_team"}
	if owner == nil || owner.teamSelectionSessions == nil || c.Organization == nil || !c.Organization.ActiveTeamSelection || c.Session == nil || c.HTTPSession == nil || c.HTTPSession.Transport != session.CredentialCookie || c.HTTPSession.AccountSessions || len(c.HTTPSession.TrustedOrigins) == 0 {
		return nil, invalid
	}
	if _, err := c.Session.Native.Cookie.DeletionAttributes(); err != nil {
		return nil, invalid
	}
	return &organizationActiveTeamHTTPState{
		cookie: c.Session.Native.Cookie, origins: slices.Clone(c.HTTPSession.TrustedOrigins), now: c.Session.Native.Execution.Clock.Now,
	}, nil
}

func (s *Server) organizationActiveTeamOperation(network identityhttp.NetworkConfig, selected *organizationHTTPState, owner *organizationState) (identityhttp.OperationDescriptor, error) {
	if selected == nil || selected.activeTeam == nil || owner == nil || owner.teamSelectionSessions == nil {
		return identityhttp.OperationDescriptor{}, identity.InvalidInputError{Field: "reference_http_organization_active_team"}
	}
	profile := selected.activeTeam
	return organizationhttp.NewActiveTeamSetOperation(organizationhttp.ActiveTeamSetConfig{
		Network: network, Sessions: owner.teamSelectionSessions, SafeRate: selected.safe,
		Cookie: profile.cookie, TrustedOrigins: profile.origins, Now: profile.now, MaximumDuration: owner.maximum,
		Native: &OrganizationService{state: s.state},
	})
}
