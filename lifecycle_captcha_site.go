package identity

import "bytes"

// LifecycleCaptchaSiteDisabledV1 names the durable native site-disable event.
const LifecycleCaptchaSiteDisabledV1 LifecycleEventSchemaV1 = "captcha.site_disabled.v1"

// LifecycleAggregateCaptchaSiteV1 identifies an opaque provisioned CAPTCHA site.
const LifecycleAggregateCaptchaSiteV1 LifecycleAggregateKindV1 = "captcha_site"

// LifecycleCaptchaSiteDisabledPayloadV1 records the actual predecessor revision.
// The schema itself means disabled. Site keys, hostnames, secrets and tokens
// never enter this payload. Zero is invalid for this union arm.
type LifecycleCaptchaSiteDisabledPayloadV1 struct{ BeforeVersion uint64 }

func validCaptchaSiteDisabledEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleCaptchaSiteDisabledV1 && s.AggregateKind == LifecycleAggregateCaptchaSiteV1 &&
		s.SiteDisabled.BeforeVersion > 0 && s.SiteDisabled.BeforeVersion < ^uint64(0) &&
		s.AggregateVersion == s.SiteDisabled.BeforeVersion+1 && s.Payload == (LifecycleIdentityCreatedPayloadV1{})
}

func readLifecycleSiteDisabledPayload(r *lifecycleAcknowledgementReader) (LifecycleCaptchaSiteDisabledPayloadV1, bool) {
	var payload LifecycleCaptchaSiteDisabledPayloadV1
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
		case "disabled":
			seen |= 1
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
			}
		case "before_version":
			seen |= 2
			payload.BeforeVersion = r.unsigned()
		case "published", "status", "configuration_changed", "cache_reset", "secret_rotated", "hibp_configured", "unavailable", "revoked", "policy_changed", "replay_completed":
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
