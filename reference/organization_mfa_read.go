package reference

import (
	"context"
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

// OrganizationMFAReadConfiguration selects the existing organization Get and
// member-list routes for completed password/MFA cookies. Core.Clock must be
// nil: the graph supplies the original session clock and current policy.
// Degraded is the shared safe-rate notification and must honor its deadline.
type OrganizationMFAReadConfiguration struct {
	Core                 organization.Config
	Get, MemberList      bool
	SafeNamespace        string
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
}

type organizationMFAReadProfile uint8

const (
	organizationMFASelectedReads organizationMFAReadProfile = iota
	organizationMFASelfList
	organizationMFATeamList
)

// ComposeStoresWithOrganizationMFAReads selects only the requested read
// routes, using the existing completed password/MFA and organization owners.
// It cannot coexist with the bearer organization configuration. It exposes
// no mutation, active-organization selection, or credential fallback.
func ComposeStoresWithOrganizationMFAReads(c StoreConfiguration, d ReferenceDependencies, selected OrganizationMFAReadConfiguration) (StoreSet, error) {
	return composeStoresWithOrganizationMFAReads(c, d, selected, organizationMFASelectedReads)
}

// ComposeStoresWithOrganizationMFASelfListReads selects the current actor's
// organization list using a completed password/MFA cookie. Get and MemberList
// stay opt-in. The selected routes share the native owner and rate boundary;
// this profile does not mount mutations, active selection, or bearer fallback.
func ComposeStoresWithOrganizationMFASelfListReads(c StoreConfiguration, d ReferenceDependencies, selected OrganizationMFAReadConfiguration) (StoreSet, error) {
	return composeStoresWithOrganizationMFAReads(c, d, selected, organizationMFASelfList)
}

// ComposeStoresWithOrganizationMFATeamListReads selects only the current
// actor's team list using a completed password/MFA cookie. Core.Teams must
// enable teams, and Get and MemberList must be false. The graph supplies
// the native organization and team histories, with no sibling routes,
// mutation authority, or bearer fallback.
func ComposeStoresWithOrganizationMFATeamListReads(c StoreConfiguration, d ReferenceDependencies, selected OrganizationMFAReadConfiguration) (StoreSet, error) {
	if selected.Get || selected.MemberList || selected.Core.Teams.MaximumTeams == 0 || selected.Core.Teams.Validate() != nil {
		return StoreSet{}, invalidOrganizationMFAReads()
	}
	return composeStoresWithOrganizationMFAReads(c, d, selected, organizationMFATeamList)
}

func composeStoresWithOrganizationMFAReads(c StoreConfiguration, d ReferenceDependencies, selected OrganizationMFAReadConfiguration, profile organizationMFAReadProfile) (StoreSet, error) {
	if c.Organization != nil || c.HTTPOrganization != nil || c.Session == nil || c.OTP == nil || c.HTTPRate == nil || d.PostgreSQL == nil {
		return StoreSet{}, invalidOrganizationMFAReads()
	}
	if profile == organizationMFASelectedReads && !selected.Get && !selected.MemberList || selected.Core.Clock != nil {
		return StoreSet{}, invalidOrganizationMFAReads()
	}
	p := c.PasswordSignin
	if p == nil || p.Native.Transport != password.CookieSignin || p.MFA == nil || p.TOTP == nil && p.OTP == nil && p.Recovery == nil {
		return StoreSet{}, invalidOrganizationMFAReads()
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{organizationMFAReads: &selected, organizationMFAReadProfile: profile})
}

type organizationMFAReadHTTPState struct {
	reader          *organization.MFAPasswordReader
	rate            *identityhttp.SafeRateLimiter
	cookie          session.CookiePolicy
	now             func() time.Time
	maximum         time.Duration
	get, memberList bool
	profile         organizationMFAReadProfile
	teamLifecycle   bool
}

func (s *organizationMFAReadHTTPState) close() {
	if s != nil {
		_ = s.rate.Close()
	}
}

func composeOrganizationMFAReadHTTP(c StoreConfiguration, d ReferenceDependencies, selected *OrganizationMFAReadConfiguration, sessions *sessionState, shared *httpRateState, profile organizationMFAReadProfile) (*organizationMFAReadHTTPState, error) {
	if selected == nil {
		return nil, nil
	}
	if c.Session == nil || sessions == nil || !sessions.reader.Configured() || shared == nil || c.HTTPRate == nil || c.PasswordSignin == nil {
		return nil, invalidOrganizationMFAReads()
	}
	// The runtime session state deliberately retains only redacted cookie
	// configuration. Use the original, already validated graph inputs here.
	native := c.Session.Native
	execution := native.Execution
	if selected.Core.PolicyVersion != execution.PolicyVersion {
		return nil, invalidOrganizationMFAReads()
	}
	if _, err := native.Cookie.DeletionAttributes(); err != nil {
		return nil, invalidOrganizationMFAReads()
	}
	core := selected.Core
	core.Clock = execution.Clock
	validation := native.Validation
	validation.Clock = execution.Clock
	reader, err := organizationpg.NewMFAPasswordReader(d.PostgreSQL, organizationpg.MFAPasswordReaderConfig{
		Core:          core,
		Session:       sessionpg.SessionServiceConfig{Repository: execution.Repository, Profile: c.PasswordSignin.Native.Profile, Validation: validation},
		Authorization: execution.Authorization,
	})
	if err != nil {
		return nil, invalidOrganizationMFAReads()
	}
	rate, err := identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
		Shared:               shared.backend,
		Namespace:            selected.SafeNamespace,
		Now:                  execution.Clock.Now,
		Degraded:             selected.Degraded,
		MaximumDuration:      c.HTTPRate.MaximumDuration,
		EmergencyMaximumKeys: selected.EmergencyMaximumKeys,
	})
	if err != nil {
		return nil, invalidOrganizationMFAReads()
	}
	return &organizationMFAReadHTTPState{
		reader: reader, rate: rate, cookie: native.Cookie, now: execution.Clock.Now,
		maximum: core.MaximumDuration, get: selected.Get, memberList: selected.MemberList, profile: profile,
		teamLifecycle: profile == organizationMFATeamList && core.Teams.LifecycleVersion == 1,
	}, nil
}

func (s *Server) organizationMFAReadFeature(network identityhttp.NetworkConfig, selected *organizationMFAReadHTTPState) (*identityhttp.Feature, error) {
	if s.state.features.session == nil {
		return nil, invalidOrganizationMFAReads()
	}
	config := organizationhttp.MFAPasswordReadConfig{
		Network: network, Sessions: s.state.features.session.reader, Reader: selected.reader, SafeRate: selected.rate,
		Cookie: selected.cookie, Now: selected.now, MaximumDuration: selected.maximum,
	}
	var (
		feature identityhttp.Feature
		err     error
	)
	switch selected.profile {
	case organizationMFATeamList:
		feature, err = organizationhttp.NewMFAPasswordTeamListFeature(organizationhttp.MFAPasswordTeamListFeatureConfig{
			Config: config, Lister: selected.reader,
		})
	case organizationMFASelfList:
		feature, err = organizationhttp.NewMFAPasswordSelfListFeature(organizationhttp.MFAPasswordSelfListFeatureConfig{
			Config: config, Lister: selected.reader, Get: selected.get, MemberList: selected.memberList,
		})
	default:
		feature, err = organizationhttp.NewMFAPasswordReadFeature(organizationhttp.MFAPasswordReadFeatureConfig{
			Config: config, Get: selected.get, MemberList: selected.memberList,
		})
	}
	if err != nil {
		return nil, err
	}
	return s.guardOrganizationFeature(feature)
}

func invalidOrganizationMFAReads() error {
	return identity.InvalidInputError{Field: "reference_http_organization_mfa_reads"}
}
