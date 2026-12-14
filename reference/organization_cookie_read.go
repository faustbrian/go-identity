package reference

import (
	"context"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

// OrganizationCookieReadProfile selects one native read authority. There is no
// default or fallback to another credential profile.
type OrganizationCookieReadProfile uint8

const (
	OrganizationReadPasskey OrganizationCookieReadProfile = iota + 1
	OrganizationReadSocialOAuth
)

// OrganizationCookieReadConfiguration selects an existing organization read
// surface using an explicitly selected passkey-only or social OAuth cookie.
// ListOrganizations enables bounded current-self discovery; Get and MemberList
// remain independently selected. False preserves the original read surface.
// Core.Clock must be nil: the graph supplies its original session clock.
type OrganizationCookieReadConfiguration struct {
	Profile              OrganizationCookieReadProfile
	Core                 organization.Config
	Get, MemberList      bool
	ListOrganizations    bool
	SafeNamespace        string
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
}

// ComposeStoresWithOrganizationCookieReads composes the selected native session
// reader and only the selected organization, member-list and current-self
// organization-list HTTP routes. An empty operation selection is invalid. It does
// not mount mutation or active-selection routes and cannot coexist with the
// bearer organization configuration. Passkey uses the regular Reference
// session graph; social OAuth must have its existing sign-in owner selected.
func ComposeStoresWithOrganizationCookieReads(c StoreConfiguration, d ReferenceDependencies, selected OrganizationCookieReadConfiguration) (StoreSet, error) {
	if c.Organization != nil || c.HTTPOrganization != nil || c.Session == nil || c.OTP == nil || c.HTTPRate == nil || d.PostgreSQL == nil ||
		!selected.ListOrganizations && !selected.Get && !selected.MemberList || selected.Core.Clock != nil || c.Passkey != nil && c.Passkey.Standalone != nil {
		return StoreSet{}, invalidOrganizationCookieReads()
	}
	switch selected.Profile {
	case OrganizationReadPasskey:
		if c.Passkey == nil || c.Passkey.TOTP != nil || !c.Session.Passkey {
			return StoreSet{}, invalidOrganizationCookieReads()
		}
	case OrganizationReadSocialOAuth:
		if c.SocialOAuth == nil || c.SocialOAuth.Signin == nil {
			return StoreSet{}, invalidOrganizationCookieReads()
		}
	default:
		return StoreSet{}, invalidOrganizationCookieReads()
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{organizationCookieReads: &selected})
}

type organizationCookieReadHTTPState struct {
	passkey           *organization.PasskeyReader
	oauth             *organization.OAuthReader
	rate              *identityhttp.SafeRateLimiter
	cookie            session.CookiePolicy
	now               func() time.Time
	maximum           time.Duration
	get, memberList   bool
	listOrganizations bool
}

func (s *organizationCookieReadHTTPState) close() {
	if s != nil {
		_ = s.rate.Close()
	}
}

func composeOrganizationCookieReadHTTP(c StoreConfiguration, d ReferenceDependencies, selected *OrganizationCookieReadConfiguration, sessions *sessionState, shared *httpRateState, passkeyAuthority sessionpg.PasskeySessionAuthority) (*organizationCookieReadHTTPState, error) {
	if selected == nil {
		return nil, nil
	}
	if c.Session == nil || sessions == nil || !sessions.reader.Configured() || shared == nil || c.HTTPRate == nil {
		return nil, invalidOrganizationCookieReads()
	}
	// Runtime state retains only public cookie attributes; use original
	// validated composition inputs for native authority and policy.
	native := c.Session.Native
	execution := native.Execution
	if selected.Core.PolicyVersion != execution.PolicyVersion {
		return nil, invalidOrganizationCookieReads()
	}
	if _, err := native.Cookie.DeletionAttributes(); err != nil {
		return nil, invalidOrganizationCookieReads()
	}
	core := selected.Core
	core.Clock = execution.Clock
	validation := native.Validation
	validation.Clock = execution.Clock
	state := &organizationCookieReadHTTPState{
		cookie: native.Cookie, now: execution.Clock.Now, maximum: core.MaximumDuration,
		get: selected.Get, memberList: selected.MemberList, listOrganizations: selected.ListOrganizations,
	}
	var err error
	switch selected.Profile {
	case OrganizationReadPasskey:
		if c.Passkey == nil {
			return nil, invalidOrganizationCookieReads()
		}
		state.passkey, err = organizationpg.NewPasskeyReader(d.PostgreSQL, organizationpg.PasskeyReaderConfig{
			Core: core, Authorization: execution.Authorization,
			Session: sessionpg.PasskeySessionServiceConfig{
				Repository: execution.Repository, Validation: validation, Authority: passkeyAuthority,
				Profile: sessionpg.PasskeyAdmissionConfig{
					GlobalAuthorityID: execution.Profile.GlobalAuthorityID, PolicyNamespace: execution.Profile.PolicyNamespace,
					Audience: execution.Profile.Audience, RPNamespace: c.Passkey.RPNamespace,
				},
			},
		})
	case OrganizationReadSocialOAuth:
		admission, selectionErr := sessionAdmissionSelection(c)
		if selectionErr != nil || admission.OAuth == nil {
			return nil, invalidOrganizationCookieReads()
		}
		state.oauth, err = organizationpg.NewOAuthReader(d.PostgreSQL, organizationpg.OAuthReaderConfig{
			Core: core, Authorization: execution.Authorization,
			Session: sessionpg.SessionServiceConfig{Repository: execution.Repository, Validation: validation, Profile: *admission.OAuth},
		})
	default:
		return nil, invalidOrganizationCookieReads()
	}
	if err != nil {
		return nil, invalidOrganizationCookieReads()
	}
	state.rate, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{
		Shared: shared.backend, Namespace: selected.SafeNamespace, Now: execution.Clock.Now,
		Degraded: selected.Degraded, MaximumDuration: c.HTTPRate.MaximumDuration, EmergencyMaximumKeys: selected.EmergencyMaximumKeys,
	})
	if err != nil {
		return nil, invalidOrganizationCookieReads()
	}
	return state, nil
}

func (s *Server) organizationCookieReadFeature(network identityhttp.NetworkConfig, selected *organizationCookieReadHTTPState) (*identityhttp.Feature, error) {
	if s.state.features.session == nil {
		return nil, invalidOrganizationCookieReads()
	}
	sessions := s.state.features.session.reader
	var feature identityhttp.Feature
	var err error
	switch {
	case selected.passkey != nil:
		config := organizationhttp.PasskeyReadConfig{
			Network: network, Sessions: sessions, Reader: selected.passkey, SafeRate: selected.rate,
			Cookie: selected.cookie, Now: selected.now, MaximumDuration: selected.maximum,
		}
		if selected.listOrganizations {
			feature, err = organizationhttp.NewPasskeySelfListFeature(organizationhttp.PasskeySelfListFeatureConfig{
				Config: config, Lister: selected.passkey, Get: selected.get, MemberList: selected.memberList,
			})
		} else {
			feature, err = organizationhttp.NewPasskeyReadFeature(organizationhttp.PasskeyReadFeatureConfig{
				Config: config, Get: selected.get, MemberList: selected.memberList,
			})
		}
	case selected.oauth != nil:
		config := organizationhttp.OAuthReadConfig{
			Network: network, Sessions: sessions, Reader: selected.oauth, SafeRate: selected.rate,
			Cookie: selected.cookie, Now: selected.now, MaximumDuration: selected.maximum,
		}
		if selected.listOrganizations {
			feature, err = organizationhttp.NewOAuthSelfListFeature(organizationhttp.OAuthSelfListFeatureConfig{
				Config: config, Lister: selected.oauth, Get: selected.get, MemberList: selected.memberList,
			})
		} else {
			feature, err = organizationhttp.NewOAuthReadFeature(organizationhttp.OAuthReadFeatureConfig{
				Config: config, Get: selected.get, MemberList: selected.memberList,
			})
		}
	default:
		return nil, invalidOrganizationCookieReads()
	}
	if err != nil {
		return nil, err
	}
	return s.guardOrganizationFeature(feature)
}

func invalidOrganizationCookieReads() error {
	return identity.InvalidInputError{Field: "reference_http_organization_cookie_reads"}
}
