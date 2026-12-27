package reference

import (
	"context"
	"fmt"
	"io"
	"slices"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	apikeyvalkey "github.com/faustbrian/go-identity/apikey/valkey"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

// APIKeyValkeyConfiguration explicitly selects standalone-TLS positive metadata
// for one modern USER tenant. PermissionReduction fixes the native maintenance
// owner and separate service actor; it cannot select a verification principal.
// Its actor policy must be independently provisioned before maintenance use.
// Organization metadata uses its separate selection. Explicit native legacy
// verification passes through unchanged without legacy cache storage.
// Namespace, DeploymentEpoch and KeyReference scope encrypted metadata; the key
// reference must exist in APIKeyConfiguration.RetainedEnvelopeKeys. Valkey's
// duration cannot exceed the native API-key operation bound. Construction has
// no I/O. Initialize owns transport acquisition; graph Close drains it without
// closing the caller's PostgreSQL pool or changing native records.
type APIKeyValkeyConfiguration struct {
	PermissionReduction apikeypg.PermissionReductionStoreConfig
	Namespace           string
	DeploymentEpoch     uint64
	KeyReference        string
	Valkey              apikeyvalkey.Config
}

// Publication of native belongs to storeState.mu at the final readiness check.
// The remaining fields are immutable after no-I/O composition.
type apiKeyValkeyState struct {
	config       apikeyvalkey.Config
	projection   apikey.PositiveProjectionConfig
	organization apikey.OrganizationProjectionAuthorityReader
	native       *apikeyvalkey.Cache
}

func composeAPIKeyValkey(c StoreConfiguration, n APIKeyConfiguration, primary *apikeypg.Service, clock apikey.ProjectionClock) (*apiKeyValkeyState, error) {
	if n.OrganizationValkey != nil {
		return composeOrganizationAPIKeyValkey(c, n, primary, clock)
	}
	if n.Valkey == nil {
		return nil, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_api_key_valkey"}
	selected := *n.Valkey
	tenants := c.Velocity.Tenants
	if c.DurableAdmission != nil {
		tenants = c.DurableAdmission.Tenants
	}
	if primary == nil || n.OrganizationOwned || !slices.Contains(tenants, string(selected.PermissionReduction.TenantID)) || selected.Valkey.MaximumDuration > n.MaximumDuration || len(n.RetainedEnvelopeKeys[selected.KeyReference]) != 32 {
		return nil, invalid
	}
	transport := selected.Valkey
	if transport.LegacyConfiguration != (apikey.Configuration{}) && transport.LegacyConfiguration != n.LegacyConfiguration {
		return nil, invalid
	}
	transport.LegacyConfiguration = n.LegacyConfiguration
	// A retained revision is native pass-through only: its keys are verified
	// by the primary, never cached.
	var retained apikey.Configuration
	if n.RetainedRevision != nil {
		retained = n.RetainedRevision.Configuration
	}
	if transport.RetainedConfiguration != (apikey.Configuration{}) && transport.RetainedConfiguration != retained {
		return nil, invalid
	}
	transport.RetainedConfiguration = retained
	transport.TrustPEM = slices.Clone(transport.TrustPEM)
	if transport.Validate() != nil {
		return nil, invalid
	}
	store, err := apikeypg.NewPermissionReductionStore(primary, selected.PermissionReduction)
	if err != nil {
		return nil, invalid
	}
	keys, err := keyring.New(n.RetainedEnvelopeKeys)
	if err != nil {
		return nil, invalid
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		return nil, invalid
	}
	projection := apikey.PositiveProjectionConfig{
		Configuration: n.Configuration, TenantID: selected.PermissionReduction.TenantID,
		Store: store, Verifier: primary, Authority: primary, Crypto: crypto, Clock: clock,
		Namespace: selected.Namespace, DeploymentEpoch: selected.DeploymentEpoch,
		KeyReference: selected.KeyReference, MaximumDuration: transport.MaximumDuration,
		MaximumBytes: transport.MaximumPayloadBytes,
	}
	if _, err := apikey.NewPositiveProjectionCodec(projection); err != nil {
		return nil, invalid
	}
	return &apiKeyValkeyState{config: transport, projection: projection}, nil
}

func (s *apiKeyValkeyState) initialize(ctx context.Context) (*apikeyvalkey.Cache, error) {
	if s == nil {
		return nil, nil
	}
	var cache *apikeyvalkey.Cache
	var err error
	if s.organization != nil {
		cache, err = apikeyvalkey.NewOrganization(ctx, s.config, s.projection, s.organization)
	} else {
		cache, err = apikeyvalkey.New(ctx, s.config, s.projection)
	}
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return cache, nil
}

func (s *apiKeyValkeyState) close() {
	if s != nil {
		s.native.Close()
	}
}

// The graph's admitted operation already holds lifetime/readiness custody.
// A selected but unpublished transport must not silently become native-only.
func (s *apiKeyState) verifier(tenant identity.TenantID) (apikey.AtomicVerifier, error) {
	if s == nil || s.native == nil {
		return nil, identity.UnavailableError{}
	}
	if s.valkey == nil || tenant != s.valkey.projection.TenantID {
		return s.native, nil
	}
	if s.valkey.native == nil {
		return nil, identity.UnavailableError{}
	}
	return s.valkey.native, nil
}

// Format redacts projection scope, wrapping references and transport custody.
func (APIKeyValkeyConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.APIKeyValkeyConfiguration(redacted)")
}

// MarshalJSON prevents implicit deployment-credential export.
func (APIKeyValkeyConfiguration) MarshalJSON() ([]byte, error) { return nil, apikey.ErrDisclosure }

// MarshalText prevents implicit deployment-credential export.
func (APIKeyValkeyConfiguration) MarshalText() ([]byte, error) { return nil, apikey.ErrDisclosure }
