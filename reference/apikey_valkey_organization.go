package reference

import (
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

// APIKeyOrganizationValkeyConfiguration explicitly selects standalone-TLS
// positive metadata for one modern organization tenant, independently of USER Valkey
// selection. PermissionReduction fixes the native organization maintenance owner
// and its separate service actor; provision that actor's scoped policy before
// maintenance use. It never authenticates as the creator or a synthetic human.
// Namespace, DeploymentEpoch and KeyReference have the same deployment custody
// as APIKeyValkeyConfiguration. Initialize acquires transport and graph Close
// drains it; native verification, quota and organization authority are borrowed
// from this graph and remain mandatory on every cold or warm call.
type APIKeyOrganizationValkeyConfiguration struct {
	PermissionReduction apikeypg.OrganizationPermissionReductionStoreConfig
	Namespace           string
	DeploymentEpoch     uint64
	KeyReference        string
	Valkey              apikeyvalkey.Config
}

func composeOrganizationAPIKeyValkey(c StoreConfiguration, n APIKeyConfiguration, primary *apikeypg.Service, clock apikey.ProjectionClock) (*apiKeyValkeyState, error) {
	invalid := identity.InvalidInputError{Field: "reference_api_key_organization_valkey"}
	selected := *n.OrganizationValkey
	tenants := c.Velocity.Tenants
	if c.DurableAdmission != nil {
		tenants = c.DurableAdmission.Tenants
	}
	if primary == nil || !n.OrganizationOwned || n.Valkey != nil || !slices.Contains(tenants, string(selected.PermissionReduction.TenantID)) || selected.Valkey.MaximumDuration > n.MaximumDuration || len(n.RetainedEnvelopeKeys[selected.KeyReference]) != 32 {
		return nil, invalid
	}
	transport := selected.Valkey
	if transport.LegacyConfiguration != (apikey.Configuration{}) && transport.LegacyConfiguration != n.LegacyConfiguration {
		return nil, invalid
	}
	transport.LegacyConfiguration = n.LegacyConfiguration
	// A retained revision is native pass-through only, as for USER keys: the
	// organization primary verifies its keys, which are never cached.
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
	store, err := apikeypg.NewOrganizationPermissionReductionStore(primary, selected.PermissionReduction)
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
		Store: store, Verifier: primary, Crypto: crypto, Clock: clock,
		Namespace: selected.Namespace, DeploymentEpoch: selected.DeploymentEpoch,
		KeyReference: selected.KeyReference, MaximumDuration: transport.MaximumDuration,
		MaximumBytes: transport.MaximumPayloadBytes,
	}
	if _, err := apikey.NewOrganizationPositiveProjectionCodec(projection, primary); err != nil {
		return nil, invalid
	}
	return &apiKeyValkeyState{config: transport, projection: projection, organization: primary}, nil
}

// Format redacts projection scope, wrapping references and transport custody.
func (APIKeyOrganizationValkeyConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.APIKeyOrganizationValkeyConfiguration(redacted)")
}

// MarshalJSON prevents implicit deployment-credential export.
func (APIKeyOrganizationValkeyConfiguration) MarshalJSON() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}

// MarshalText prevents implicit deployment-credential export.
func (APIKeyOrganizationValkeyConfiguration) MarshalText() ([]byte, error) {
	return nil, apikey.ErrDisclosure
}
