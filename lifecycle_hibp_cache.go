package identity

import (
	"bytes"

	"github.com/faustbrian/go-authorization/v3"
)

// LifecycleHIBPCacheResetV1 names a durable native cache revision transition,
// not a reset request or acknowledgement from an in-memory checker.
const LifecycleHIBPCacheResetV1 LifecycleEventSchemaV1 = "hibp.cache_reset.v1"

// LifecycleAggregateHIBPConfigurationV1 identifies an opaque provisioned native
// profile, never a password/hash prefix, endpoint or provider response.
const LifecycleAggregateHIBPConfigurationV1 LifecycleAggregateKindV1 = "hibp_configuration"

// LifecycleHIBPCacheResetPayloadV1 records the actual positive predecessor.
// cache_reset=true is fixed by the schema. No provider/configuration payload or
// secret enters the envelope; durable version custody belongs to the native owner.
type LifecycleHIBPCacheResetPayloadV1 struct{ BeforeVersion uint64 }

func validHIBPCacheResetEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleHIBPCacheResetV1 && s.AggregateKind == LifecycleAggregateHIBPConfigurationV1 &&
		s.CacheReset.BeforeVersion > 0 && s.CacheReset.BeforeVersion < ^uint64(0) &&
		s.AggregateVersion == s.CacheReset.BeforeVersion+1 && s.Actor.Kind == authorization.SubjectServiceAccount &&
		s.Payload == (LifecycleIdentityCreatedPayloadV1{}) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) &&
		s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{}) && s.ConfigurationChanged == (LifecycleCaptchaConfigurationChangedPayloadV1{}) &&
		s.SecretRotated == (LifecycleCaptchaSecretRotatedPayloadV1{})
}

func readLifecycleHIBPCacheResetPayload(r *lifecycleAcknowledgementReader) (LifecycleHIBPCacheResetPayloadV1, bool) {
	var payload LifecycleHIBPCacheResetPayloadV1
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
		case "cache_reset":
			seen |= 1
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
			}
		case "before_version":
			seen |= 2
			payload.BeforeVersion = r.unsigned()
		case "status", "disabled", "published", "configuration_changed", "secret_rotated", "hibp_configured", "unavailable", "revoked", "policy_changed", "replay_completed":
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
