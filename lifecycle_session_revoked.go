package identity

import "bytes"

// LifecycleSessionRevokedV1 names the durable native single-session revocation
// catalog event. Constructing it does not revoke a session or prove commit.
const LifecycleSessionRevokedV1 LifecycleEventSchemaV1 = "session.revoked.v1"

// LifecycleAggregateSessionV1 identifies an opaque native session aggregate,
// never its bearer, cookie, device label or session-family authority.
const LifecycleAggregateSessionV1 LifecycleAggregateKindV1 = "session"

// LifecycleSessionRevokedPayloadV1 records the actual positive predecessor of
// the native revocation transition. AggregateVersion is its immediate successor;
// the unchanged stored session payload version is not the successor. The wire
// marker revoked=true is fixed by the schema. No token or free-form reason is kept.
type LifecycleSessionRevokedPayloadV1 struct{ BeforeVersion uint64 }

func validSessionRevokedEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleSessionRevokedV1 && s.AggregateKind == LifecycleAggregateSessionV1 &&
		s.SessionRevoked.BeforeVersion > 0 && s.SessionRevoked.BeforeVersion < ^uint64(0) &&
		s.AggregateVersion == s.SessionRevoked.BeforeVersion+1 &&
		s.Payload == (LifecycleIdentityCreatedPayloadV1{}) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) &&
		s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{}) && s.ConfigurationChanged == (LifecycleCaptchaConfigurationChangedPayloadV1{}) &&
		s.SecretRotated == (LifecycleCaptchaSecretRotatedPayloadV1{}) && s.CacheReset == (LifecycleHIBPCacheResetPayloadV1{}) &&
		s.HIBPConfigurationChanged == (LifecycleHIBPConfigurationChangedPayloadV1{}) && s.EpochUnavailable == (LifecycleRiskEpochUnavailablePayloadV1{})
}

func readLifecycleSessionRevokedPayload(r *lifecycleAcknowledgementReader) (LifecycleSessionRevokedPayloadV1, bool) {
	var payload LifecycleSessionRevokedPayloadV1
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
		case "revoked":
			seen |= 1
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
			}
		case "before_version":
			seen |= 2
			payload.BeforeVersion = r.unsigned()
		case "status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset", "hibp_configured", "unavailable", "policy_changed", "replay_completed":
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
