package identity_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func replayCompletedFixture(t *testing.T) identity.LifecycleEnvelopeSpecV1 {
	s := canonicalRiskEpochFixture(t)
	s.Schema, s.AggregateKind = identity.LifecycleRiskReplayCompletedV1, identity.LifecycleAggregateRiskVelocityReplayV1
	s.EpochPublished = identity.LifecycleRiskEpochPublishedPayloadV1{}
	s.ReplayCompleted = identity.LifecycleRiskReplayCompletedPayloadV1{Completed: true}
	s.AggregateVersion = 3
	return s
}

func TestRiskReplayCompletedCanonicalTransition(t *testing.T) {
	for _, generation := range []uint64{1, 7, ^uint64(0)} {
		s := replayCompletedFixture(t)
		s.AggregateVersion = generation
		e, err := identity.NewLifecycleEnvelopeV1(s)
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := e.MarshalBinary()
		parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
		if err != nil || parsed.Record() != s {
			t.Fatal("original replay completion metadata lost", err)
		}
	}
	s := replayCompletedFixture(t)
	for name, edit := range map[string]func(*identity.LifecycleEnvelopeSpecV1){
		"not-completed":   func(s *identity.LifecycleEnvelopeSpecV1) { s.ReplayCompleted.Completed = false },
		"zero-generation": func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion = 0 },
		"user-actor":      func(s *identity.LifecycleEnvelopeSpecV1) { s.Actor.Kind = authorization.SubjectUser },
		"epoch-aggregate": func(s *identity.LifecycleEnvelopeSpecV1) {
			s.AggregateKind = identity.LifecycleAggregateRiskVelocityEpochV1
		},
		"status":      func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusActive },
		"published":   func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochPublished.BeforeVersion = 1 },
		"unavailable": func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochUnavailable.BeforeVersion = 1 },
		"policy":      func(s *identity.LifecycleEnvelopeSpecV1) { s.RiskPolicyChanged.BeforeVersion = 1 },
		"session":     func(s *identity.LifecycleEnvelopeSpecV1) { s.SessionRevoked.BeforeVersion = 1 },
		"cache":       func(s *identity.LifecycleEnvelopeSpecV1) { s.CacheReset.BeforeVersion = 1 },
	} {
		bad := s
		edit(&bad)
		if value, err := identity.NewLifecycleEnvelopeV1(bad); err == nil || value.Valid() {
			t.Fatal("false or mixed replay completion accepted", name)
		}
	}
	// No other arm may carry the replay completion payload.
	for _, other := range []identity.LifecycleEnvelopeSpecV1{canonicalRiskEpochFixture(t), unavailableEpochFixture(t), riskPolicyLifecycleFixture(t)} {
		other.ReplayCompleted.Completed = true
		if value, err := identity.NewLifecycleEnvelopeV1(other); err == nil || value.Valid() {
			t.Fatal("another arm admitted the replay completion payload", other.Schema)
		}
	}
}

func TestRiskReplayCompletedForeignMarkersAndMinorRetention(t *testing.T) {
	cases := []struct {
		s       identity.LifecycleEnvelopeSpecV1
		fields  map[string][]byte
		foreign []string
	}{
		{canonicalRiskEpochFixture(t), map[string][]byte{"published": {0xf5}, "before_version": {0}}, []string{"replay_completed"}},
		{unavailableEpochFixture(t), map[string][]byte{"unavailable": {0xf5}, "before_version": {1}}, []string{"replay_completed"}},
		{replayCompletedFixture(t), map[string][]byte{"replay_completed": {0xf5}}, []string{"status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset", "hibp_configured", "unavailable", "revoked", "policy_changed"}},
	}
	for _, minor := range []uint16{0, 1, ^uint16(0)} {
		for _, c := range cases {
			c.s.SchemaMinor = minor
			e, err := identity.NewLifecycleEnvelopeV1(c.s)
			if err != nil {
				t.Fatal(err)
			}
			wire, _ := e.MarshalBinary()
			payload := hibpLifecyclePayload(c.fields)
			if bytes.Count(wire, payload) != 1 {
				t.Fatal("fixture did not select exact payload")
			}
			for _, foreign := range c.foreign {
				for _, flag := range []byte{0xf4, 0xf5} {
					c.fields[foreign] = []byte{flag}
					mixed := bytes.Replace(wire, payload, hibpLifecyclePayload(c.fields), 1)
					delete(c.fields, foreign)
					if value, err := identity.ParseLifecycleEnvelopeV1(mixed); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || value.Valid() {
						t.Fatal("known foreign marker treated as future minor", c.s.Schema, foreign, minor)
					}
				}
			}
		}
	}
	s := replayCompletedFixture(t)
	s.SchemaMinor = 1
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := e.MarshalBinary()
	fields := map[string][]byte{"replay_completed": {0xf5}}
	payload := hibpLifecyclePayload(fields)
	fields["x"] = []byte{1}
	future := bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
	parsed, err := identity.ParseLifecycleEnvelopeV1(future)
	if err != nil || parsed.Record() != s {
		t.Fatal("unknown minor changed replay completion metadata", err)
	}
	retained, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(retained, future) {
		t.Fatal("unknown minor bytes rewritten", err)
	}
	if value, err := identity.ParseLifecycleEnvelopeV1(bytes.Replace(wire, payload, hibpLifecyclePayload(map[string][]byte{"replay_completed": {0xf4}}), 1)); err == nil || value.Valid() {
		t.Fatal("false replay completion marker accepted")
	}
}
