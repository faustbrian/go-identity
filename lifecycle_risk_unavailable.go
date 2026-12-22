package identity

import (
	"bytes"

	"github.com/faustbrian/go-authorization/v3"
)

// LifecycleRiskEpochUnavailableV1 records withdrawal of durable primary epoch
// eligibility, not a Valkey reset, erased counters or evidence of native health.
const LifecycleRiskEpochUnavailableV1 LifecycleEventSchemaV1 = "risk_valkey.epoch_unavailable.v1"

// LifecycleRiskEpochUnavailablePayloadV1 records the actual positive predecessor
// revision of a canonically published epoch. unavailable=true is schema-fixed;
// the native transition owns the revision and original occurrence time.
type LifecycleRiskEpochUnavailablePayloadV1 struct{ BeforeVersion uint64 }

func validRiskEpochUnavailableEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleRiskEpochUnavailableV1 && s.AggregateKind == LifecycleAggregateRiskVelocityEpochV1 &&
		s.EpochUnavailable.BeforeVersion > 0 && s.EpochUnavailable.BeforeVersion < ^uint64(0) &&
		s.AggregateVersion == s.EpochUnavailable.BeforeVersion+1 && s.Actor.Kind == authorization.SubjectServiceAccount &&
		s.Payload == (LifecycleIdentityCreatedPayloadV1{}) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) &&
		s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{}) && s.ConfigurationChanged == (LifecycleCaptchaConfigurationChangedPayloadV1{}) &&
		s.SecretRotated == (LifecycleCaptchaSecretRotatedPayloadV1{}) && s.CacheReset == (LifecycleHIBPCacheResetPayloadV1{}) &&
		s.HIBPConfigurationChanged == (LifecycleHIBPConfigurationChangedPayloadV1{})
}

func readLifecycleEpochUnavailablePayload(r *lifecycleAcknowledgementReader) (LifecycleRiskEpochUnavailablePayloadV1, bool) {
	var payload LifecycleRiskEpochUnavailablePayloadV1
	n := r.head(5)
	if n < 2 || n > 16 {
		r.valid = false
		return payload, false
	}
	var previous []byte
	var seen uint8
	extra := false
	for i := uint64(0); i < n && r.valid; i++ {
		key := r.text(64)
		encoded := privacyCBORText(nil, key)
		if i > 0 && bytes.Compare(previous, encoded) >= 0 {
			r.valid = false
			break
		}
		previous = encoded
		switch key {
		case "unavailable":
			seen |= 1
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
			}
		case "before_version":
			seen |= 2
			payload.BeforeVersion = r.unsigned()
		case "status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset", "hibp_configured", "revoked", "policy_changed", "replay_completed":
			r.valid = false
		default:
			extra = true
			skipLifecycleMinorValue(r, 0)
		}
	}
	if seen != 3 {
		r.valid = false
	}
	return payload, extra
}
