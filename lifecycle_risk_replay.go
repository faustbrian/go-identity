package identity

import (
	"bytes"

	"github.com/faustbrian/go-authorization/v3"
)

// LifecycleRiskReplayCompletedV1 records that one recovery lease generation
// replayed the primary journal to its closed cut. It is not native
// publication, health, counter state or evidence of current admission.
const LifecycleRiskReplayCompletedV1 LifecycleEventSchemaV1 = "risk_valkey.replay_completed.v1"

// LifecycleAggregateRiskVelocityReplayV1 identifies the original random boot
// epoch's replay history. Its version is the recovery lease generation, so
// each takeover or renewal that closes a cut records its own completion.
const LifecycleAggregateRiskVelocityReplayV1 LifecycleAggregateKindV1 = "risk_velocity_replay"

// LifecycleRiskReplayCompletedPayloadV1 marks a completed replay. The wire
// carries replay_completed=true only; the cut, positions and counters stay in
// the native owner. Completed is true exactly for this arm.
type LifecycleRiskReplayCompletedPayloadV1 struct{ Completed bool }

func validRiskReplayCompletedEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleRiskReplayCompletedV1 && s.AggregateKind == LifecycleAggregateRiskVelocityReplayV1 &&
		s.ReplayCompleted.Completed && s.AggregateVersion > 0 && s.Actor.Kind == authorization.SubjectServiceAccount &&
		s.Payload == (LifecycleIdentityCreatedPayloadV1{}) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) &&
		s.EpochPublished == (LifecycleRiskEpochPublishedPayloadV1{}) && s.ConfigurationChanged == (LifecycleCaptchaConfigurationChangedPayloadV1{}) &&
		s.SecretRotated == (LifecycleCaptchaSecretRotatedPayloadV1{}) && s.CacheReset == (LifecycleHIBPCacheResetPayloadV1{}) &&
		s.HIBPConfigurationChanged == (LifecycleHIBPConfigurationChangedPayloadV1{}) && s.EpochUnavailable == (LifecycleRiskEpochUnavailablePayloadV1{}) &&
		s.SessionRevoked == (LifecycleSessionRevokedPayloadV1{}) && s.SessionFamilyRevoked == (LifecycleSessionFamilyRevokedPayloadV1{}) &&
		s.RiskPolicyChanged == (LifecycleRiskPolicyChangedPayloadV1{})
}

func readLifecycleRiskReplayCompletedPayload(r *lifecycleAcknowledgementReader) (LifecycleRiskReplayCompletedPayloadV1, bool) {
	var payload LifecycleRiskReplayCompletedPayloadV1
	n := r.head(5)
	if n < 1 || n > 16 {
		r.valid = false
		return payload, false
	}
	var previous []byte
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
		case "replay_completed":
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
				payload.Completed = true
			}
		case "status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset", "hibp_configured", "unavailable", "revoked", "policy_changed", "before_version":
			r.valid = false
		default:
			extra = true
			skipLifecycleMinorValue(r, 0)
		}
	}
	if !payload.Completed {
		r.valid = false
	}
	return payload, extra
}
