package reference

import (
	"context"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	scimhttp "github.com/faustbrian/go-identity/http/scim"
	"github.com/faustbrian/go-identity/session"
	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

// HTTPManagedSCIMCreateConfiguration opts into native managed connection
// creation for core User mappings and RemoveMembership. Provisioning supplies
// field policy and an existing service principal in the graph's authority,
// not a configured connection or credential. Reference retains no raw
// issued bearer. AdminRate must be nil to reuse an already selected shared
// organization admin owner; otherwise configure the same native quota owner.
type HTTPManagedSCIMCreateConfiguration struct {
	Authorization      authorization.Service
	PolicyVersion      uint64
	MaximumDuration    time.Duration
	CursorKey          [32]byte
	Provisioning       scimpg.Config
	CredentialKey      [32]byte
	CredentialLifetime time.Duration
	AdminRate          *ManagedSCIMCreateAdminConfiguration
	// EnableTokenRevoke exposes the opt-in exact administrator revocation
	// route and includes the nonsecret token ID on first bearer disclosure.
	EnableTokenRevoke bool
	// MappingUpdate opts into the separate cookie/CSRF mapping mutation.
	MappingUpdate *ManagedSCIMMappingUpdateConfiguration
	// Rotation opts into the separate browser-session bearer rotation.
	Rotation *ManagedSCIMRotationConfiguration
	// Deletion opts into a browser request that denies local provisioning and
	// returns the pending cleanup cascade. Install its selected history first.
	Deletion *ManagedSCIMConnectionDeleteConfiguration
}

// ManagedSCIMMappingUpdateConfiguration supplies the exact trusted HTTPS
// Origins for the browser mapping route. The graph's ordinary cookie and
// retained session synchronizer keys are reused; no separate key owner exists.
type ManagedSCIMMappingUpdateConfiguration struct {
	TrustedOrigins []identityhttp.Origin
}

// ManagedSCIMRotationConfiguration selects the exact HTTPS Origins allowed
// to rotate a bearer using the graph's original browser session.
type ManagedSCIMRotationConfiguration struct {
	TrustedOrigins []identityhttp.Origin
}

// ManagedSCIMConnectionDeleteConfiguration selects the exact trusted HTTPS
// origins for deletion using the existing browser session and synchronizer.
type ManagedSCIMConnectionDeleteConfiguration struct {
	TrustedOrigins []identityhttp.Origin
}

// ComposeStoresWithManagedSCIMTokenRevokeCookie selects the original browser
// cookie and stored synchronizer for named SCIM token revocation. Managed
// Create must enable token revocation so it returns the nonsecret token ID.
// The cookie profile replaces the bearer profile at the same route; other
// managed operations keep their original transports.
func ComposeStoresWithManagedSCIMTokenRevokeCookie(c StoreConfiguration, d ReferenceDependencies, trustedOrigins []identityhttp.Origin) (StoreSet, error) {
	if c.HTTPManagedSCIMCreate == nil || !c.HTTPManagedSCIMCreate.EnableTokenRevoke || len(trustedOrigins) == 0 || len(trustedOrigins) > 128 {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_http_managed_scim_token_revoke_cookie"}
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{managedSCIMTokenRevokeCookieOrigins: slices.Clone(trustedOrigins)})
}

// ManagedSCIMCreateAdminConfiguration supplies the stable deployment quota
// identity and synchronous denial auditor when there is no organization HTTP
// admin owner to borrow. The Reference PostgreSQL backend remains shared.
type ManagedSCIMCreateAdminConfiguration struct {
	Namespace string
	Key       [32]byte
	Denied    func(context.Context, organizationhttp.AdminRateEvent) error
}

func (HTTPManagedSCIMCreateConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.HTTPManagedSCIMCreateConfiguration(redacted)")
}

func (HTTPManagedSCIMCreateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "reference_http_managed_scim_create"}
}

func (c HTTPManagedSCIMCreateConfiguration) MarshalText() ([]byte, error) { return c.MarshalJSON() }

func (ManagedSCIMCreateAdminConfiguration) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "reference.ManagedSCIMCreateAdminConfiguration(redacted)")
}

func (ManagedSCIMCreateAdminConfiguration) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "reference_http_managed_scim_create"}
}

func (c ManagedSCIMCreateAdminConfiguration) MarshalText() ([]byte, error) { return c.MarshalJSON() }

type managedSCIMCreateState struct {
	native        *scimpg.ManagedConnectionService
	rate          *organizationhttp.AdminRateLimiter
	ownsRate      bool
	limits        scim.Limits
	maximum       time.Duration
	revoke        bool
	update        *scimpg.ManagedConnectionCookieUpdater
	cookie        session.CookiePolicy
	origins       []identityhttp.Origin
	rotation      *scimpg.ManagedConnectionCookieRotator
	rotateOrigins []identityhttp.Origin
	rotateRate    *identityhttp.KeyedSecretRateLimiter
	deletion      *scimpg.ManagedConnectionCookieDeleter
	deleteOrigins []identityhttp.Origin
	cookieRevoker *scimpg.ManagedConnectionCookieTokenRevoker
	revokeOrigins []identityhttp.Origin
}

func (m *managedSCIMCreateState) close() {
	if m == nil {
		return
	}
	if m.ownsRate {
		_ = m.rate.Close()
	}
	if m.rotateRate != nil {
		_ = m.rotateRate.Close()
	}
}

func (s *storeState) composeManagedSCIMCreate(c StoreConfiguration, d ReferenceDependencies, sessions *sessionState, org *organizationState, httpOrg *organizationHTTPState, cookieRevocationOrigins []identityhttp.Origin) (*managedSCIMCreateState, error) {
	if c.HTTPManagedSCIMCreate == nil {
		return nil, nil
	}
	n := *c.HTTPManagedSCIMCreate
	invalid := identity.InvalidInputError{Field: "reference_http_managed_scim_create"}
	if s.httpRate == nil {
		return nil, invalid
	}
	native, err := composeManagedSCIMConnection(c, d, sessions, org, ManagedSCIMConnectionConfiguration{
		Authorization: n.Authorization, PolicyVersion: n.PolicyVersion, MaximumDuration: n.MaximumDuration,
		CursorKey: n.CursorKey, Provisioning: n.Provisioning, CredentialKey: n.CredentialKey, CredentialLifetime: n.CredentialLifetime,
	})
	if err != nil {
		return nil, invalid
	}
	state := &managedSCIMCreateState{native: native, limits: n.Provisioning.Limits, maximum: n.MaximumDuration, revoke: n.EnableTokenRevoke}
	if n.MappingUpdate != nil || n.Rotation != nil || n.Deletion != nil || len(cookieRevocationOrigins) != 0 {
		field := "reference_http_managed_scim_connection_delete"
		switch {
		case n.MappingUpdate != nil:
			field = "reference_http_managed_scim_mapping_update"
		case n.Rotation != nil:
			field = "reference_http_managed_scim_rotation"
		case len(cookieRevocationOrigins) != 0:
			field = "reference_http_managed_scim_token_revoke_cookie"
		}
		if c.Session == nil {
			return nil, identity.InvalidInputError{Field: field}
		}
		state.cookie = c.Session.Native.Cookie
		if _, err := state.cookie.DeletionAttributes(); err != nil {
			return nil, identity.InvalidInputError{Field: field}
		}
	}
	if len(cookieRevocationOrigins) != 0 {
		state.cookieRevoker, err = scimpg.NewManagedConnectionCookieTokenRevoker(native, c.Session.CSRFKeys)
		if err != nil {
			return nil, identity.InvalidInputError{Field: "reference_http_managed_scim_token_revoke_cookie"}
		}
		state.revokeOrigins = slices.Clone(cookieRevocationOrigins)
	}
	if n.MappingUpdate != nil {
		invalid := identity.InvalidInputError{Field: "reference_http_managed_scim_mapping_update"}
		if len(n.MappingUpdate.TrustedOrigins) == 0 || len(n.MappingUpdate.TrustedOrigins) > 128 {
			return nil, invalid
		}
		state.update, err = scimpg.NewManagedConnectionCookieUpdater(native, c.Session.CSRFKeys)
		if err != nil {
			return nil, invalid
		}
		state.origins = slices.Clone(n.MappingUpdate.TrustedOrigins)
	}
	if n.Rotation != nil {
		invalid := identity.InvalidInputError{Field: "reference_http_managed_scim_rotation"}
		if len(n.Rotation.TrustedOrigins) == 0 || len(n.Rotation.TrustedOrigins) > 128 {
			return nil, invalid
		}
		state.rotation, err = scimpg.NewManagedConnectionCookieRotator(native, c.Session.CSRFKeys)
		if err != nil {
			return nil, invalid
		}
		state.rotateOrigins = slices.Clone(n.Rotation.TrustedOrigins)
	}
	if n.Deletion != nil {
		invalid := identity.InvalidInputError{Field: "reference_http_managed_scim_connection_delete"}
		if len(n.Deletion.TrustedOrigins) == 0 || len(n.Deletion.TrustedOrigins) > 128 {
			return nil, invalid
		}
		state.deletion, err = scimpg.NewManagedConnectionCookieDeleter(native, c.Session.CSRFKeys)
		if err != nil {
			return nil, invalid
		}
		state.deleteOrigins = slices.Clone(n.Deletion.TrustedOrigins)
	}
	if httpOrg != nil && httpOrg.admin != nil {
		if n.AdminRate != nil {
			return nil, invalid
		}
		state.rate = httpOrg.admin
	} else {
		if n.AdminRate == nil {
			return nil, invalid
		}
		state.rate, err = organizationhttp.NewAdminRateLimiter(organizationhttp.AdminRateConfig{
			Shared: s.httpRate.backend, Namespace: n.AdminRate.Namespace, Key: n.AdminRate.Key, Now: time.Now,
			Denied: n.AdminRate.Denied, MaximumDuration: c.HTTPRate.MaximumDuration,
		})
		if err != nil {
			return nil, invalid
		}
		state.ownsRate = true
	}
	if state.rotation != nil {
		state.rotateRate, err = identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{
			Shared: s.httpRate.backend, Namespace: c.HTTPRate.Namespace, Key: c.HTTPRate.IdentifierKey,
			Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration,
		})
		if err != nil {
			state.close()
			return nil, identity.InvalidInputError{Field: "reference_http_managed_scim_rotation"}
		}
	}
	return state, nil
}

func (s *Server) managedSCIMCreateFeature(network identityhttp.NetworkConfig) (identityhttp.Feature, error) {
	f := s.state.features
	selected := f.httpManagedSCIMCreate
	config := scimhttp.ManagedCreateConfig{
		Network: network, Sessions: f.session.reader, Creator: selected.native, AdminRate: selected.rate,
		Limits: selected.limits, Now: time.Now, MaximumDuration: selected.maximum,
	}
	if selected.revoke {
		return scimhttp.NewManagedCreateFeatureWithTokenID(config, nil)
	}
	return scimhttp.NewManagedCreateFeature(config)
}

func (s *Server) managedSCIMTokenRevokeFeature(network identityhttp.NetworkConfig) (identityhttp.Feature, error) {
	f := s.state.features
	selected := f.httpManagedSCIMCreate
	if selected.cookieRevoker != nil {
		return scimhttp.NewManagedTokenRevokeCookieFeature(scimhttp.ManagedTokenRevokeCookieConfig{
			Network: network, Cookie: selected.cookie, TrustedOrigins: selected.revokeOrigins,
			Revoker: selected.cookieRevoker, AdminRate: selected.rate, MaximumDuration: selected.maximum,
		})
	}
	return scimhttp.NewManagedTokenRevokeFeature(scimhttp.ManagedTokenRevokeConfig{
		Network: network, Sessions: f.session.reader, Revoker: selected.native,
		AdminRate: selected.rate, Now: time.Now, MaximumDuration: selected.maximum,
	})
}

func (s *Server) managedSCIMMappingUpdateFeature(network identityhttp.NetworkConfig) (identityhttp.Feature, error) {
	selected := s.state.features.httpManagedSCIMCreate
	return scimhttp.NewManagedMappingUpdateFeature(scimhttp.ManagedMappingUpdateConfig{
		Network: network, Cookie: selected.cookie, TrustedOrigins: selected.origins,
		Updater: selected.update, AdminRate: selected.rate,
		Limits: selected.limits, MaximumDuration: selected.maximum,
	})
}

func (s *Server) managedSCIMRotationFeature(network identityhttp.NetworkConfig) (identityhttp.Feature, error) {
	selected := s.state.features.httpManagedSCIMCreate
	return scimhttp.NewManagedRotationFeature(scimhttp.ManagedRotationConfig{
		Network: network, Cookie: selected.cookie, TrustedOrigins: selected.rotateOrigins,
		Rotator: selected.rotation, SecretRate: selected.rotateRate, MaximumDuration: selected.maximum,
	})
}

func (s *Server) managedSCIMConnectionDeleteFeature(network identityhttp.NetworkConfig) (identityhttp.Feature, error) {
	selected := s.state.features.httpManagedSCIMCreate
	return scimhttp.NewManagedConnectionDeleteFeature(scimhttp.ManagedConnectionDeleteConfig{
		Network: network, Cookie: selected.cookie, TrustedOrigins: selected.deleteOrigins,
		Deleter: selected.deletion, AdminRate: selected.rate, MaximumDuration: selected.maximum,
	})
}
