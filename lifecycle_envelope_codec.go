package identity

import (
	"bytes"
	"sort"
	"unicode/utf8"

	"github.com/faustbrian/go-authorization/v3"
)

// Field knowledge remains closed here. Reuse the existing RFC8949 shortest-head
// codec; no public arbitrary-map, recursive payload or alternate encoding API.
func lifecycleEnvelopeMap(fields map[string][]byte) []byte {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		return bytes.Compare(privacyCBORText(nil, keys[i]), privacyCBORText(nil, keys[j])) < 0
	})
	wire := privacyCBORHead(nil, 5, uint64(len(keys)))
	for _, key := range keys {
		wire = privacyCBORText(wire, key)
		wire = append(wire, fields[key]...)
	}
	return wire
}

func lifecycleEnvelopeCBOR(s LifecycleEnvelopeSpecV1) []byte {
	number := func(n uint64) []byte { return privacyCBORHead(nil, 0, n) }
	text := func(s string) []byte { return privacyCBORText(nil, s) }
	instant := number(uint64(s.OccurredAtMicroseconds))
	if s.OccurredAtMicroseconds < 0 {
		instant = privacyCBORHead(nil, 1, uint64(-(s.OccurredAtMicroseconds + 1)))
	}
	payload := lifecycleEnvelopeMap(map[string][]byte{"status": text(string(s.Payload.Status))})
	if s.Schema == LifecycleRiskReplayCompletedV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"replay_completed": {0xf5}})
	}
	if s.Schema == LifecycleRiskPolicyChangedV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"policy_changed": {0xf5}, "before_version": number(s.RiskPolicyChanged.BeforeVersion)})
	}
	if s.Schema == LifecycleSessionRevokedV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"revoked": {0xf5}, "before_version": number(s.SessionRevoked.BeforeVersion)})
	}
	if s.Schema == LifecycleSessionFamilyRevokedV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"revoked": {0xf5}, "before_version": number(s.SessionFamilyRevoked.BeforeVersion)})
	}
	if s.Schema == LifecycleRiskEpochUnavailableV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"unavailable": {0xf5}, "before_version": number(s.EpochUnavailable.BeforeVersion)})
	}
	if s.Schema == LifecycleHIBPConfigurationChangedV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"hibp_configured": {0xf5}, "before_version": number(s.HIBPConfigurationChanged.BeforeVersion)})
	}
	if s.Schema == LifecycleCaptchaSecretRotatedV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"secret_rotated": {0xf5}, "before_version": number(s.SecretRotated.BeforeVersion)})
	}
	if s.Schema == LifecycleHIBPCacheResetV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"cache_reset": {0xf5}, "before_version": number(s.CacheReset.BeforeVersion)})
	}
	if s.Schema == LifecycleCaptchaConfigurationChangedV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"configuration_changed": {0xf5}, "before_version": number(s.ConfigurationChanged.BeforeVersion)})
	}
	if s.Schema == LifecycleCaptchaSiteDisabledV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"disabled": {0xf5}, "before_version": number(s.SiteDisabled.BeforeVersion)})
	}
	if s.Schema == LifecycleRiskEpochPublishedV1 {
		payload = lifecycleEnvelopeMap(map[string][]byte{"published": {0xf5}, "before_version": number(s.EpochPublished.BeforeVersion)})
	}
	return lifecycleEnvelopeMap(map[string][]byte{
		"event_id": text(string(s.EventID)), "schema": text(string(s.Schema)), "schema_major": number(uint64(s.SchemaMajor)), "schema_minor": number(uint64(s.SchemaMinor)),
		"aggregate_kind": text(string(s.AggregateKind)), "aggregate_id": text(string(s.AggregateID)), "aggregate_version": number(s.AggregateVersion),
		"tenant_id": text(string(s.TenantID)), "command_id": text(string(s.CommandID)), "occurred_at": instant, "policy_version": number(s.PolicyVersion),
		"actor":          lifecycleEnvelopeMap(map[string][]byte{"kind": text(string(s.Actor.Kind)), "id": text(string(s.Actor.ID))}),
		"correlation_id": text(string(s.CorrelationID)), "payload": payload,
	})
}

// ParseLifecycleEnvelopeV1 accepts bounded canonical CBOR only. Duplicate or
// unordered keys, non-shortest values, unsupported schema/major, trailing bytes
// and invalid union arms fail before a caller can apply anything. Future minor
// fields are bounded, ignored semantically and retained byte-for-byte. Known
// foreign payload markers are not future fields and reject at every minor.
func ParseLifecycleEnvelopeV1(wire []byte) (LifecycleEnvelopeV1, error) {
	if len(wire) == 0 || len(wire) > 4096 {
		return LifecycleEnvelopeV1{}, ErrInvalidLifecycleEnvelope
	}
	r := lifecycleAcknowledgementReader{wire: wire, valid: true}
	count := r.head(5)
	if count < 14 || count > 16 {
		return LifecycleEnvelopeV1{}, ErrInvalidLifecycleEnvelope
	}
	var s LifecycleEnvelopeSpecV1
	var seen uint16
	unknown := false
	var previous []byte
	for i := uint64(0); i < count && r.valid; i++ {
		key := r.text(64)
		encoded := privacyCBORText(nil, key)
		if i > 0 && bytes.Compare(previous, encoded) >= 0 {
			r.valid = false
			break
		}
		previous = encoded
		var field uint16
		switch key {
		case "event_id":
			field = 1 << 0
			s.EventID = LifecycleEventID(r.text(22))
		case "schema":
			field = 1 << 1
			s.Schema = LifecycleEventSchemaV1(r.text(128))
		case "schema_major":
			field = 1 << 2
			s.SchemaMajor = r.uint16()
		case "schema_minor":
			field = 1 << 3
			s.SchemaMinor = r.uint16()
		case "aggregate_kind":
			field = 1 << 4
			s.AggregateKind = LifecycleAggregateKindV1(r.text(32))
		case "aggregate_id":
			field = 1 << 5
			s.AggregateID = SubjectID(r.text(22))
		case "aggregate_version":
			field = 1 << 6
			s.AggregateVersion = r.unsigned()
		case "tenant_id":
			field = 1 << 7
			s.TenantID = TenantID(r.text(22))
		case "command_id":
			field = 1 << 8
			s.CommandID = CommandID(r.text(22))
		case "occurred_at":
			field = 1 << 9
			s.OccurredAtMicroseconds = r.signed()
		case "policy_version":
			field = 1 << 10
			s.PolicyVersion = r.unsigned()
		case "actor":
			field = 1 << 11
			var extra bool
			s.Actor, extra = readLifecycleActor(&r)
			unknown = unknown || extra
		case "correlation_id":
			field = 1 << 12
			s.CorrelationID = CommandID(r.text(22))
		case "payload":
			field = 1 << 13
			var extra bool
			if s.Schema == LifecycleRiskPolicyChangedV1 {
				s.RiskPolicyChanged, extra = readLifecycleRiskPolicyChangedPayload(&r)
			} else if s.Schema == LifecycleRiskReplayCompletedV1 {
				s.ReplayCompleted, extra = readLifecycleRiskReplayCompletedPayload(&r)
			} else if s.Schema == LifecycleSessionRevokedV1 {
				s.SessionRevoked, extra = readLifecycleSessionRevokedPayload(&r)
			} else if s.Schema == LifecycleSessionFamilyRevokedV1 {
				// The wire shape is the same; schema and aggregate select the
				// distinct typed arm, not a single-session authority upgrade.
				var payload LifecycleSessionRevokedPayloadV1
				payload, extra = readLifecycleSessionRevokedPayload(&r)
				s.SessionFamilyRevoked.BeforeVersion = payload.BeforeVersion
			} else if s.Schema == LifecycleRiskEpochUnavailableV1 {
				s.EpochUnavailable, extra = readLifecycleEpochUnavailablePayload(&r)
			} else if s.Schema == LifecycleHIBPConfigurationChangedV1 {
				s.HIBPConfigurationChanged, extra = readLifecycleHIBPConfigurationChangedPayload(&r)
			} else if s.Schema == LifecycleCaptchaSiteDisabledV1 {
				s.SiteDisabled, extra = readLifecycleSiteDisabledPayload(&r)
			} else if s.Schema == LifecycleCaptchaSecretRotatedV1 {
				s.SecretRotated, extra = readLifecycleSecretRotatedPayload(&r)
			} else if s.Schema == LifecycleHIBPCacheResetV1 {
				s.CacheReset, extra = readLifecycleHIBPCacheResetPayload(&r)
			} else if s.Schema == LifecycleCaptchaConfigurationChangedV1 {
				s.ConfigurationChanged, extra = readLifecycleConfigurationChangedPayload(&r)
			} else if s.Schema == LifecycleRiskEpochPublishedV1 {
				s.EpochPublished, extra = readLifecycleEpochPublishedPayload(&r)
			} else {
				s.Payload, extra = readLifecycleCreationPayload(&r)
			}
			unknown = unknown || extra
		default:
			unknown = true
			skipLifecycleMinorValue(&r, 0)
		}
		seen |= field
	}
	if !r.valid || r.position != len(wire) || seen != (1<<14)-1 || unknown && s.SchemaMinor == 0 || !validLifecycleEnvelope(s) {
		return LifecycleEnvelopeV1{}, ErrInvalidLifecycleEnvelope
	}
	return LifecycleEnvelopeV1{state: &lifecycleEnvelopeState{record: s, wire: bytes.Clone(wire)}}, nil
}

// Unknown minor data never enters the typed payload. A hard depth/member/field
// bound rejects recursive allocation, indefinite values, floats and tags.
func skipLifecycleMinorValue(r *lifecycleAcknowledgementReader, depth int) {
	if !r.valid || depth > 4 || r.position >= len(r.wire) {
		r.valid = false
		return
	}
	major := r.wire[r.position] >> 5
	switch major {
	case 0, 1:
		r.head(major)
	case 2, 3:
		n := r.head(major)
		if !r.valid || n > 256 || n > uint64(len(r.wire)-r.position) {
			r.valid = false
			return
		}
		if major == 3 && !utf8.Valid(r.wire[r.position:r.position+int(n)]) {
			r.valid = false
			return
		}
		r.position += int(n)
	case 4, 5:
		n := r.head(major)
		if n > 16 {
			r.valid = false
			return
		}
		var previous []byte
		for i := uint64(0); i < n && r.valid; i++ {
			if major == 5 {
				key := r.text(64)
				encoded := privacyCBORText(nil, key)
				if i > 0 && bytes.Compare(previous, encoded) >= 0 {
					r.valid = false
					return
				}
				previous = encoded
			}
			skipLifecycleMinorValue(r, depth+1)
		}
	case 7:
		value := r.wire[r.position]
		r.position++
		if value != 0xf4 && value != 0xf5 {
			r.valid = false
		}
	default:
		r.valid = false
	}
}

func readLifecycleActor(r *lifecycleAcknowledgementReader) (LifecycleActorV1, bool) {
	var actor LifecycleActorV1
	n := r.head(5)
	if n < 2 || n > 16 {
		r.valid = false
		return actor, false
	}
	var previous []byte
	seen := uint8(0)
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
		case "id":
			seen |= 1
			actor.ID = SubjectID(r.text(22))
		case "kind":
			seen |= 2
			actor.Kind = authorization.SubjectKind(r.text(32))
		default:
			extra = true
			skipLifecycleMinorValue(r, 0)
		}
	}
	if seen != 3 {
		r.valid = false
	}
	return actor, extra
}

func readLifecycleCreationPayload(r *lifecycleAcknowledgementReader) (LifecycleIdentityCreatedPayloadV1, bool) {
	var payload LifecycleIdentityCreatedPayloadV1
	n := r.head(5)
	if n < 1 || n > 16 {
		r.valid = false
		return payload, false
	}
	var previous []byte
	seen := false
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
		case "status":
			seen = true
			payload.Status = Status(r.text(32))
		case "disabled", "published", "before_version", "configuration_changed", "cache_reset", "secret_rotated", "hibp_configured", "unavailable", "revoked", "policy_changed", "replay_completed":
			r.valid = false
		default:
			extra = true
			skipLifecycleMinorValue(r, 0)
		}
	}
	if !seen {
		r.valid = false
	}
	return payload, extra
}
