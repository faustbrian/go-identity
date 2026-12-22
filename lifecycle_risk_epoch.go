package identity

import (
	"bytes"

	"github.com/faustbrian/go-authorization/v3"
)

// LifecycleRiskEpochPublishedV1 is the durable primary confirmation of the
// configured native owner's original epoch publication, not healthy admission.
const LifecycleRiskEpochPublishedV1 LifecycleEventSchemaV1 = "risk_valkey.epoch_published.v1"

// LifecycleAggregateRiskVelocityEpochV1 identifies the original random boot epoch.
const LifecycleAggregateRiskVelocityEpochV1 LifecycleAggregateKindV1 = "risk_velocity_epoch"

// LifecycleRiskEpochPublishedPayloadV1 records the actual predecessor revision.
// The first selected publication advances 0 to 1. This revision belongs to the
// native epoch transition, never unchanged lease generation or replay position.
// The wire's published=true is fixed by this schema; no native details are kept.
type LifecycleRiskEpochPublishedPayloadV1 struct{ BeforeVersion uint64 }

func validRiskEpochPublishedEnvelope(s LifecycleEnvelopeSpecV1) bool {
	return s.Schema == LifecycleRiskEpochPublishedV1 && s.AggregateKind == LifecycleAggregateRiskVelocityEpochV1 &&
		s.EpochPublished.BeforeVersion < ^uint64(0) && s.AggregateVersion == s.EpochPublished.BeforeVersion+1 &&
		s.Payload == (LifecycleIdentityCreatedPayloadV1{}) && s.SiteDisabled == (LifecycleCaptchaSiteDisabledPayloadV1{}) &&
		s.Actor.Kind == authorization.SubjectServiceAccount
}

func readLifecycleEpochPublishedPayload(r *lifecycleAcknowledgementReader) (LifecycleRiskEpochPublishedPayloadV1, bool) {
	var payload LifecycleRiskEpochPublishedPayloadV1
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
		case "published":
			seen |= 1
			if r.position >= len(r.wire) || r.wire[r.position] != 0xf5 {
				r.valid = false
			} else {
				r.position++
			}
		case "before_version":
			seen |= 2
			payload.BeforeVersion = r.unsigned()
		case "disabled", "status", "configuration_changed", "cache_reset", "secret_rotated", "hibp_configured", "unavailable", "revoked", "policy_changed", "replay_completed":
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
