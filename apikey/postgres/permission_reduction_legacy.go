package postgres

import "github.com/faustbrian/go-identity/apikey"

// NewLegacyPermissionReductionStore selects the primary's explicit imported
// USER verify-only/Narrow/no-cache profile, never a caller-selected configuration.
// The ordinary modern Store and issuance remain unchanged. Current owner,
// configuration and service-actor authority are fenced by the existing Work.
// Construction performs no I/O; the borrowed primary must outlive the Store.
func NewLegacyPermissionReductionStore(primary *Service, c PermissionReductionStoreConfig) (*PermissionReductionStore, error) {
	if primary == nil {
		return nil, apikey.ErrInvalid
	}
	store, err := NewPermissionReductionStore(primary, c)
	if err != nil {
		return nil, err
	}
	legacy := primary.config().LegacyConfiguration
	profile := legacy.Spec()
	if legacy.Validate() != nil || profile.Algorithm != apikey.AlgorithmLegacySHA256V1 || profile.State != apikey.ConfigurationVerifyOnly || profile.PermissionReduction != apikey.PermissionReductionNarrow || profile.Cache != apikey.CacheDisabled {
		return nil, apikey.ErrInvalid
	}
	store.primary = primary.withConfiguration(legacy)
	return store, nil
}
