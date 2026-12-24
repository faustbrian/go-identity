package reference

import (
	"context"
	"fmt"
	"io"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	identityhttp "github.com/faustbrian/go-identity/http"
	apikeyhttp "github.com/faustbrian/go-identity/http/apikey"
)

// HTTPAPIKeyConfiguration selects each strict-password-bearer management route
// independently. Native APIKey, Session and HTTPRate are required. Mutations
// use the same immutable secret namespace/key as other secret integrations;
// changing that deployment identity resets budgets and debit correlation.
// Reads borrow the existing session/MFA/email/passkey safe limiter. Supply
// StandaloneRate only when none exists; parallel emergency budgets are rejected.
type HTTPAPIKeyConfiguration struct {
	// UserCreateMetadata admits bounded metadata in original self-owned creation.
	// Create must be selected; organization metadata selection is independent.
	UserCreateMetadata bool
	// OrganizationCreateMetadata admits bounded metadata in original organization
	// issuance only. Create and OrganizationOwned must both be explicit.
	OrganizationCreateMetadata bool
	Create, Rotate, Revoke     bool
	// Update independently selects exact name/permission replacement. It uses
	// the existing keyed secret-rate owner and never generates a credential.
	Update bool
	// QuotaReduction selects only explicit modern USER capacity reduction.
	// Native APIKey.QuotaReduction must also be selected. Optional modern USER
	// positive metadata still requires current native quota on every attempt.
	QuotaReduction bool
	Get, List      bool
	// AdministrativeMetadata replaces the selected read routes with explicit
	// administrator-to-user reads. It cannot coexist with mutation or organization
	// selection; native exact target/configuration policy is still mandatory.
	AdministrativeMetadata bool
	// AdministrativeRevocation selects only explicit administrator-to-user
	// revocation. It cannot coexist with self, organization or metadata routes.
	AdministrativeRevocation bool
	// LegacyAdministrativeRevocation additionally fixes that exclusive route to
	// the explicitly selected native imported USER profile. It never changes
	// ordinary modern administrative or self/organization management authority.
	LegacyAdministrativeRevocation bool
	// OrganizationOwned separately selects organization management on HTTP.
	// Native organization support alone must not expand transport authority.
	OrganizationOwned bool
	SecretNamespace   string
	SecretKey         [32]byte
	StandaloneRate    *APIKeyMetadataRateConfiguration
}

// APIKeyMetadataRateConfiguration selects a safe-read owner only when no other
// safe HTTP owner is selected. Degraded must synchronously record emergency
// decisions within ctx and support concurrent calls; it grants no key authority.
type APIKeyMetadataRateConfiguration struct {
	Namespace            string
	EmergencyMaximumKeys int
	Degraded             func(context.Context, identityhttp.SafeRateEvent) error
}

type apiKeyHTTPState struct {
	config    HTTPAPIKeyConfiguration
	limiter   *identityhttp.KeyedSecretRateLimiter
	safe      *identityhttp.SafeRateLimiter
	ownedSafe bool
}

func (s *apiKeyHTTPState) close() {
	if s != nil && s.limiter != nil {
		_ = s.limiter.Close()
	}
	if s != nil && s.ownedSafe && s.safe != nil {
		_ = s.safe.Close()
	}
}
func composeAPIKeyHTTP(c StoreConfiguration, owner *apiKeyState, shared *httpRateState, sessions *sessionHTTPState, mfa *mfaListHTTPState, addresses *emailAddressesHTTPState, passkeys *passkeyHTTPState) (_ *apiKeyHTTPState, err error) {
	if c.HTTPAPIKey == nil {
		return nil, nil
	}
	h := *c.HTTPAPIKey
	invalid := identity.InvalidInputError{Field: "reference_http_api_key"}
	if h.UserCreateMetadata && !h.Create {
		return nil, invalid
	}
	if h.OrganizationCreateMetadata && (!h.Create || !h.OrganizationOwned) {
		return nil, invalid
	}
	if h.QuotaReduction && (!h.Update || h.Create || h.Rotate || h.Revoke || h.Get || h.List || h.OrganizationOwned || h.AdministrativeMetadata || owner == nil || !owner.quotaReduction) {
		return nil, invalid
	}
	mutations, reads := h.Create || h.Rotate || h.Revoke || h.Update, h.Get || h.List
	if h.AdministrativeMetadata && (!reads || mutations || h.OrganizationOwned) {
		return nil, invalid
	}
	if h.AdministrativeRevocation && (!h.Revoke || h.Create || h.Rotate || h.Update || reads || h.OrganizationOwned || h.AdministrativeMetadata) {
		return nil, invalid
	}
	if h.LegacyAdministrativeRevocation && (!h.AdministrativeRevocation || owner == nil || owner.legacyAdministrator == nil) {
		return nil, invalid
	}
	if owner == nil || shared == nil || c.HTTPRate == nil || !mutations && !reads || h.OrganizationOwned && !owner.organization || h.List && !owner.metadataPaging || !reads && h.StandaloneRate != nil {
		return nil, invalid
	}
	out := &apiKeyHTTPState{config: h}
	defer func() {
		if err != nil {
			out.close()
		}
	}()
	if mutations {
		out.limiter, err = identityhttp.NewKeyedSecretRateLimiter(identityhttp.KeyedSecretRateConfig{Shared: shared.backend, Namespace: h.SecretNamespace, Key: h.SecretKey, Now: time.Now, MaximumDuration: c.HTTPRate.MaximumDuration})
		if err != nil {
			return nil, invalid
		}
	}
	if reads {
		switch {
		case sessions != nil:
			out.safe = sessions.rate
		case mfa != nil:
			out.safe = mfa.rate
		case addresses != nil:
			out.safe = addresses.rate
		case passkeys != nil:
			out.safe = passkeys.safe
		}
		if out.safe != nil {
			if h.StandaloneRate != nil {
				return nil, invalid
			}
		} else {
			if h.StandaloneRate == nil {
				return nil, invalid
			}
			r := *h.StandaloneRate
			out.safe, err = identityhttp.NewSafeRateLimiter(identityhttp.SafeRateConfig{Shared: shared.backend, Namespace: r.Namespace, Now: time.Now, Degraded: r.Degraded, MaximumDuration: c.HTTPRate.MaximumDuration, EmergencyMaximumKeys: r.EmergencyMaximumKeys})
			if err != nil {
				return nil, invalid
			}
			out.ownedSafe = true
		}
	}
	return out, nil
}

func (s *Server) apiKeyFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	management, err := s.apiKeyManagementFeature(network)
	if err != nil {
		return nil, err
	}
	f := s.state.features
	if f == nil || !f.httpAPIKeyVerify {
		return management, nil
	}
	if f.apiKey == nil || s.state.httpRate == nil || f.apiKey.valkey != nil {
		return nil, identity.InvalidInputError{Field: "reference_http_api_key_verify"}
	}
	verification, err := apikeyhttp.NewVerificationFeature(apikeyhttp.VerificationFeatureConfig{Verify: true, VerificationConfig: apikeyhttp.VerificationConfig{
		Network: network, Verifier: &APIKeyService{state: s.state}, Configuration: f.apiKey.configuration,
		Rate: s.state.httpRate.limiter, Now: time.Now, MaximumDuration: f.apiKey.maximum,
	}})
	if err != nil {
		return nil, err
	}
	ops := verification.Operations()
	for i := range ops {
		ops[i].Handler = &passkeyLifetimeHandler{state: s.state, next: ops[i].Handler}
	}
	if management != nil {
		ops = append(management.Operations(), ops...)
	}
	feature, err := identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/apikey", Operations: ops})
	return &feature, err
}

func validateAPIKeyVerifySelection(c StoreConfiguration) error {
	if !c.HTTPAPIKeyVerify {
		return nil
	}
	invalid := identity.InvalidInputError{Field: "reference_http_api_key_verify"}
	n := c.APIKey
	if n == nil || c.HTTPRate == nil || n.Valkey != nil || n.OrganizationValkey != nil || n.Configuration.Validate() != nil {
		return invalid
	}
	p := n.Configuration.Spec()
	if p.Algorithm != apikey.AlgorithmModernHMACSHA256 || p.State != apikey.ConfigurationActive || p.PermissionReduction != apikey.PermissionReductionNarrow || p.Quota != apikey.QuotaUnlimited || p.Cache != apikey.CacheDisabled {
		return invalid
	}
	return nil
}

func (s *Server) apiKeyManagementFeature(network identityhttp.NetworkConfig) (*identityhttp.Feature, error) {
	f := s.state.features
	if f == nil || f.httpAPIKey == nil {
		return nil, nil
	}
	if f.apiKey == nil || f.session == nil {
		return nil, identity.InvalidInputError{Field: "reference_http_api_key"}
	}
	h, n := f.httpAPIKey, f.apiKey
	native := n.selfOnly
	var organizationCreator apikeyhttp.OrganizationCreator
	if h.config.OrganizationOwned {
		native = n.native
		if h.config.Create {
			organizationCreator = native
		}
	}
	var feature identityhttp.Feature
	var err error
	if h.config.AdministrativeRevocation {
		var revoker apikey.AdministrativeRevoker = n.selfOnly
		if h.config.LegacyAdministrativeRevocation {
			revoker = n.legacyAdministrator
		}
		feature, err = apikeyhttp.NewAdministrativeRevocationFeature(apikeyhttp.AdministrativeRevocationFeatureConfig{Config: apikeyhttp.Config{Network: network, Sessions: f.session.reader, SecretRate: h.limiter, Now: time.Now, MaximumDuration: n.maximum}, Revoker: revoker})
	} else if h.config.AdministrativeMetadata {
		feature, err = apikeyhttp.NewAdministrativeMetadataFeature(apikeyhttp.AdministrativeMetadataFeatureConfig{Config: apikeyhttp.Config{Network: network, Sessions: f.session.reader, SafeRate: h.safe, Now: time.Now, MaximumDuration: n.maximum}, Metadata: n.selfOnly, Get: h.config.Get, List: h.config.List})
	} else {
		feature, err = apikeyhttp.NewFeature(apikeyhttp.FeatureConfig{Config: apikeyhttp.Config{Network: network, Sessions: f.session.reader, Creator: native, OrganizationCreator: organizationCreator, Rotator: native, Revoker: native, Updater: native, Getter: native, Lister: native, SecretRate: h.limiter, SafeRate: h.safe, Now: time.Now, MaximumDuration: n.maximum, QuotaReduction: h.config.QuotaReduction, OrganizationCreateMetadata: h.config.OrganizationCreateMetadata, UserCreateMetadata: h.config.UserCreateMetadata}, Create: h.config.Create, Rotate: h.config.Rotate, Revoke: h.config.Revoke, Update: h.config.Update, Get: h.config.Get, List: h.config.List, OrganizationOwned: h.config.OrganizationOwned})
	}
	if err != nil {
		return nil, err
	}
	ops, err := identityhttp.NewOperationDescriptors(identityhttp.FeatureServices{Features: []identityhttp.Feature{feature}})
	if err != nil {
		return nil, err
	}
	for i := range ops {
		ops[i].Handler = &passkeyLifetimeHandler{state: s.state, next: ops[i].Handler}
	}
	feature, err = identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/apikey", Operations: ops})
	return &feature, err
}
func (HTTPAPIKeyConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.HTTPAPIKeyConfiguration(redacted)")
}
func (HTTPAPIKeyConfiguration) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }
func (HTTPAPIKeyConfiguration) MarshalText() ([]byte, error) { return nil, apikey.ErrDisclosure }

// Format redacts deployment policy and callbacks.
func (APIKeyMetadataRateConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.APIKeyMetadataRateConfiguration(redacted)")
}

// MarshalJSON rejects implicit callback/policy export.
func (APIKeyMetadataRateConfiguration) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}

// MarshalText rejects implicit callback/policy export.
func (APIKeyMetadataRateConfiguration) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
