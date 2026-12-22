package identity

import (
	"bytes"

	"github.com/faustbrian/go-authorization/v3"
)

// LifecycleRiskPolicyChangedV1 records a committed native policy selection,
// not a configuration request, key rotation or renewed evidence validity.
const LifecycleRiskPolicyChangedV1 LifecycleEventSchemaV1 = "risk.policy_changed.v1"

// LifecycleAggregateRiskPolicyV1 identifies an opaque provisioned risk policy.
const LifecycleAggregateRiskPolicyV1 LifecycleAggregateKindV1 = "risk_policy"

// LifecycleRiskPolicyChangedPayloadV1 records the positive predecessor revision.
// AggregateVersion is its immediate successor. Policy settings, digest-key
// references, evidence and secret material are deliberately absent.
type LifecycleRiskPolicyChangedPayloadV1 struct{ BeforeVersion uint64 }

func validRiskPolicyChangedEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleRiskPolicyChangedV1 && s.AggregateKind == LifecycleAggregateRiskPolicyV1 &&
		s.RiskPolicyChanged.BeforeVersion > 0 && s.RiskPolicyChanged.BeforeVersion < ^uint64(0) &&
		s.AggregateVersion == s.RiskPolicyChanged.BeforeVersion+1 && s.Actor.Kind == authorization.SubjectServiceAccount &&
		s.Payload == (LifecycleIdentityCreatedPayloadV1{}) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) &&
		s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{}) && s.ConfigurationChanged == (LifecycleCaptchaConfigurationChangedPayloadV1{}) &&
		s.SecretRotated == (LifecycleCaptchaSecretRotatedPayloadV1{}) && s.CacheReset == (LifecycleHIBPCacheResetPayloadV1{}) &&
		s.HIBPConfigurationChanged == (LifecycleHIBPConfigurationChangedPayloadV1{}) && s.EpochUnavailable == (LifecycleRiskEpochUnavailablePayloadV1{}) &&
		s.SessionRevoked == (LifecycleSessionRevokedPayloadV1{}) && s.SessionFamilyRevoked == (LifecycleSessionFamilyRevokedPayloadV1{})
}

func readLifecycleRiskPolicyChangedPayload(r *lifecycleAcknowledgementReader) (LifecycleRiskPolicyChangedPayloadV1, bool) {
	var payload LifecycleRiskPolicyChangedPayloadV1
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
		case "policy_changed":
			seen |= 1
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
			}
		case "before_version":
			seen |= 2
			payload.BeforeVersion = r.unsigned()
		case "status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset", "hibp_configured", "unavailable", "revoked", "replay_completed":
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
