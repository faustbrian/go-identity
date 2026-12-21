package reference

import (
	"slices"

	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
)

// DeliveryConfigurationMetadata is the native delivery owner's detached policy
// inventory and optional normalized signed callback body budget. Policies are
// ordered by numeric version. SenderConcurrency is per sender instance, not the
// graph-wide capacity reported by DeliveryWorkerMetadata. Zero callback bytes
// means signed receipt callbacks are unselected, not unlimited.
type DeliveryConfigurationMetadata = deliverypg.ConfigurationMetadata

// DeliveryConfigurationMetadata reads the exact retained enqueue owner's safe
// configuration without I/O, callbacks or worker execution. False means no
// completed feature composition, selected delivery or complete native owner.
// It is available before initialization and after Close, but proves neither
// readiness nor durable policy registration. Every read owns both its policy
// slice and nested backoff slices; concurrent reads are independent.
func (f FeatureSet) DeliveryConfigurationMetadata() (DeliveryConfigurationMetadata, bool) {
	if f.state == nil {
		return DeliveryConfigurationMetadata{}, false
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	features := f.state.features
	if features == nil || !features.composed || features.delivery == nil {
		return DeliveryConfigurationMetadata{}, false
	}
	return features.delivery.ConfigurationMetadata()
}

// DeliveryConfiguration returns the selected retained delivery configuration,
// if the composed native owner was available. False means unselected or
// unavailable, not a default policy. Every read owns both its policy and nested
// backoff slices, including reads from copies of the same immutable summary.
func (summary DiagnosticsSummary) DeliveryConfiguration() (DeliveryConfigurationMetadata, bool) {
	if summary.deliveryConfiguration == nil {
		return DeliveryConfigurationMetadata{}, false
	}
	metadata := *summary.deliveryConfiguration
	metadata.Policies = slices.Clone(metadata.Policies)
	for i := range metadata.Policies {
		metadata.Policies[i].BackoffCeilings = slices.Clone(metadata.Policies[i].BackoffCeilings)
	}
	return metadata, true
}
