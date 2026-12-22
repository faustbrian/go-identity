package identity

import "bytes"

// LifecycleCaptchaSecretRotatedV1 names the durable native provider-secret-rotation event.
const LifecycleCaptchaSecretRotatedV1 LifecycleEventSchemaV1 = "captcha.secret_rotated.v1"

// LifecycleCaptchaSecretRotatedPayloadV1 records the actual predecessor revision.
// The schema itself means provider secret rotated. Site keys, hostnames, secrets and tokens
// never enter this payload. Zero is invalid for this union arm.
type LifecycleCaptchaSecretRotatedPayloadV1 struct{ BeforeVersion uint64 }

func validCaptchaSecretRotatedEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleCaptchaSecretRotatedV1 && s.AggregateKind == LifecycleAggregateCaptchaSiteV1 &&
		s.SecretRotated.BeforeVersion > 0 && s.SecretRotated.BeforeVersion < ^uint64(0) &&
		s.AggregateVersion == s.SecretRotated.BeforeVersion+1 && s.Payload == (LifecycleIdentityCreatedPayloadV1{}) && s.CacheReset == (LifecycleHIBPCacheResetPayloadV1{})
}

func readLifecycleSecretRotatedPayload(r *lifecycleAcknowledgementReader) (LifecycleCaptchaSecretRotatedPayloadV1, bool) {
	var payload LifecycleCaptchaSecretRotatedPayloadV1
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
		case "secret_rotated":
			seen |= 1
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
			}
		case "before_version":
			seen |= 2
			payload.BeforeVersion = r.unsigned()
		case "status", "disabled", "published", "configuration_changed", "cache_reset", "hibp_configured", "unavailable", "revoked", "policy_changed", "replay_completed":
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
