package reference

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// DurableAdmissionConfiguration selects the PostgreSQL-only deployment's
// durable fixed-window admission authority. No store or fabricated result may
// be supplied by callers. Namespace/replay custody is stable across restarts;
// dimension Keys retain complete newest-first history. Tenants is an explicit
// 1..128 scope allowlist. MaximumRecords and Timeout obey DurableCounterConfig.
// Capacity exhaustion denies rather than evicting retained attempts. Protected
// mutation counters remain owned by their native transaction participants.
type DurableAdmissionConfiguration struct {
	Schema, Namespace string
	Policy            risk.Policy
	Keys              []risk.CounterDigestKey
	ReplayKey         []byte
	Tenants           []string
	MaximumRecords    int64
	Timeout           time.Duration
}

func (DurableAdmissionConfiguration) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "reference.DurableAdmissionConfiguration(redacted)")
}
func (DurableAdmissionConfiguration) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (DurableAdmissionConfiguration) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}

func composeDurableAdmission(c StoreConfiguration, d ReferenceDependencies, migrationPolicy *MigrationApplyPolicy,
	httpRate *httpRateState, proxyAuthority *oauthpg.ProviderAuthority, proxyRetirement *oauthpg.ProxyRetirementAuthority,
	maintenance OAuthProxyMaintenanceSchema, profiles referenceWorkflowProfiles) (StoreSet, error) {
	if !emptyVelocity(c.Velocity) {
		return StoreSet{}, identity.InvalidInputError{Field: "reference_counter_ownership"}
	}
	n := *c.DurableAdmission
	store, err := riskpg.NewDurableCounterStore(riskpg.DurableCounterConfig{Pool: d.PostgreSQL, Schema: n.Schema, Namespace: n.Namespace, Policy: n.Policy, Keys: n.Keys, ReplayKey: n.ReplayKey, Tenants: n.Tenants, MaximumRecords: n.MaximumRecords, Timeout: n.Timeout})
	if err != nil {
		return StoreSet{}, err
	}
	tenants := make(map[string]*tenantRecovery, len(n.Tenants))
	for _, tenant := range n.Tenants {
		tenants[tenant] = &tenantRecovery{counter: store, health: &velocityHealth{check: func(ctx context.Context) error { return store.Check(ctx, tenant) }}}
	}
	lifetime, cancel := context.WithCancel(context.Background())
	drained := make(chan struct{})
	close(drained)
	state := &storeState{pool: d.PostgreSQL, lifetime: lifetime, cancel: cancel, drained: drained, tenants: tenants, policy: n.Policy, keys: append([]risk.CounterDigestKey(nil), n.Keys...), config: VelocityStoreConfiguration{Schema: n.Schema, PrimaryTimeout: n.Timeout}, migrations: migrationPolicy, httpRate: httpRate, durable: true, durableStore: store, proxyPreviewAuthority: proxyAuthority, proxyPreviewRetirement: proxyRetirement, proxyMaintenance: maintenance}
	if c.ProviderDiscovery == nil {
		// Workflow builders still take their native policy and allocation inputs
		// through the private Velocity fields. The standalone provider catalog
		// validates the original selection and takes no workflow counter inputs.
		c.Velocity.Schema = n.Schema
		c.Velocity.Native.Policy = n.Policy
		c.Velocity.Native.Keys = append([]risk.CounterDigestKey(nil), n.Keys...)
	}
	if err := state.composeSelectedFeatureStores(c, d, profiles); err != nil {
		cancel()
		return StoreSet{}, err
	}
	return StoreSet{state: state}, nil
}

// emptyVelocity reports a velocity configuration with every field, native
// fields included, at its zero value. Any set field, such as ClusterHosts
// alone, is a second counter owner beside durable admission and is refused,
// never ignored; a field added later is covered without listing it here.
func emptyVelocity(v VelocityStoreConfiguration) bool {
	return reflect.ValueOf(v).IsZero()
}
