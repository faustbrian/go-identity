package identity

import "bytes"

// LifecycleCaptchaConfigurationChangedV1 names the durable native configuration-change event.
const LifecycleCaptchaConfigurationChangedV1 LifecycleEventSchemaV1 = "captcha.configuration_changed.v1"

// LifecycleCaptchaConfigurationChangedPayloadV1 records the actual predecessor revision.
// The schema itself means configuration changed. Site keys, hostnames, secrets and tokens
// never enter this payload. Zero is invalid for this union arm.
type LifecycleCaptchaConfigurationChangedPayloadV1 struct{ BeforeVersion uint64 }

func validCaptchaConfigurationChangedEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleCaptchaConfigurationChangedV1 && s.AggregateKind == LifecycleAggregateCaptchaSiteV1 &&
		s.ConfigurationChanged.BeforeVersion > 0 && s.ConfigurationChanged.BeforeVersion < ^uint64(0) &&
		s.AggregateVersion == s.ConfigurationChanged.BeforeVersion+1 && s.Payload == (LifecycleIdentityCreatedPayloadV1{})
}

func readLifecycleConfigurationChangedPayload(r *lifecycleAcknowledgementReader) (LifecycleCaptchaConfigurationChangedPayloadV1, bool) {
	var payload LifecycleCaptchaConfigurationChangedPayloadV1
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
		case "configuration_changed":
			seen |= 1
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
			}
		case "before_version":
			seen |= 2
			payload.BeforeVersion = r.unsigned()
		case "status", "disabled", "published", "cache_reset", "secret_rotated", "hibp_configured", "unavailable", "revoked", "policy_changed", "replay_completed":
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
