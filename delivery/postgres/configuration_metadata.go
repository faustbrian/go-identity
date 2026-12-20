package postgres

import (
	"maps"
	"slices"
	"time"
)

// PolicyMetadata describes the retained limits of one numeric delivery policy
// version. SenderConcurrency is a per-sender-instance ceiling, not the combined
// worker capacity of a deployment. BackoffCeilings is owned by the recipient.
type PolicyMetadata struct {
	Version           uint64
	Attempts          uint8
	SenderTimeout     time.Duration
	SenderConcurrency uint8
	BackoffCeilings   []time.Duration
	DedupeTTL         time.Duration
}

// ConfigurationMetadata is the detached, non-secret configuration retained by
// the local delivery owner. Policies are ordered by ascending Version.
// ProviderReceiptBytes is the normalized signed callback body budget, or zero
// when signed receipt callbacks are not selected.
type ConfigurationMetadata struct {
	Policies             []PolicyMetadata
	ProviderReceiptBytes int
}

// ConfigurationMetadata returns the locally retained deployment settings without
// IO or invoking any dependency. It is available before Initialize, reports all
// retained policies rather than selecting one for a worker, and proves neither
// durable registration nor operational readiness. Results are detached; repeated
// or concurrent calls are independent. Nil and zero services return false.
func (s *EnqueueService) ConfigurationMetadata() (ConfigurationMetadata, bool) {
	if s == nil || s.policies == nil || len(s.policies.profiles) == 0 {
		return ConfigurationMetadata{}, false
	}
	versions := slices.Sorted(maps.Keys(s.policies.profiles))
	metadata := ConfigurationMetadata{Policies: make([]PolicyMetadata, 0, len(versions))}
	for _, version := range versions {
		policy := s.policies.profiles[version]
		metadata.Policies = append(metadata.Policies, PolicyMetadata{
			Version:           version,
			Attempts:          policy.Attempts,
			SenderTimeout:     policy.SenderTimeout,
			SenderConcurrency: policy.SenderConcurrency,
			BackoffCeilings:   slices.Clone(policy.BackoffCeilings),
			DedupeTTL:         policy.DedupeTTL,
		})
	}
	if s.receipts != nil {
		metadata.ProviderReceiptBytes = s.receipts.auth.maxBytes
	}
	return metadata, true
}
