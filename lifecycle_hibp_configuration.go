package identity

import (
	"bytes"

	"github.com/faustbrian/go-authorization/v3"
)

// LifecycleHIBPConfigurationChangedV1 records an actual native provider profile
// transition, distinct from physical cache reset or a configuration request.
const LifecycleHIBPConfigurationChangedV1 LifecycleEventSchemaV1 = "hibp.configuration_changed.v1"

// LifecycleHIBPConfigurationChangedPayloadV1 records only the actual positive
// predecessor on the existing opaque HIBP configuration aggregate. Concrete
// settings/digests, endpoints, keys, candidates and provider data stay absent.
type LifecycleHIBPConfigurationChangedPayloadV1 struct{ BeforeVersion uint64 }

func validHIBPConfigurationChangedEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleHIBPConfigurationChangedV1 && s.AggregateKind == LifecycleAggregateHIBPConfigurationV1 &&
		s.HIBPConfigurationChanged.BeforeVersion > 0 && s.HIBPConfigurationChanged.BeforeVersion < ^uint64(0) &&
		s.AggregateVersion == s.HIBPConfigurationChanged.BeforeVersion+1 && s.Actor.Kind == authorization.SubjectServiceAccount &&
		s.Payload == (LifecycleIdentityCreatedPayloadV1{}) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) &&
		s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{}) && s.ConfigurationChanged == (LifecycleCaptchaConfigurationChangedPayloadV1{}) &&
		s.SecretRotated == (LifecycleCaptchaSecretRotatedPayloadV1{}) && s.CacheReset == (LifecycleHIBPCacheResetPayloadV1{})
}

func readLifecycleHIBPConfigurationChangedPayload(r *lifecycleAcknowledgementReader) (LifecycleHIBPConfigurationChangedPayloadV1, bool) {
	var payload LifecycleHIBPConfigurationChangedPayloadV1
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
		case "hibp_configured":
			seen |= 1
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
			}
		case "before_version":
			seen |= 2
			payload.BeforeVersion = r.unsigned()
		case "status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset", "unavailable", "revoked", "policy_changed", "replay_completed":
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
