package identity_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func unavailableEpochFixture(t *testing.T) identity.LifecycleEnvelopeSpecV1 {
	s := canonicalRiskEpochFixture(t)
	s.Schema = identity.LifecycleRiskEpochUnavailableV1
	s.EpochPublished = identity.LifecycleRiskEpochPublishedPayloadV1{}
	s.EpochUnavailable = identity.LifecycleRiskEpochUnavailablePayloadV1{BeforeVersion: 1}
	s.AggregateVersion = 2
	return s
}

func TestRiskEpochUnavailableCanonicalTransition(t *testing.T) {
	for _, before := range []uint64{1, 7, ^uint64(0) - 1} {
		s := unavailableEpochFixture(t)
		s.EpochUnavailable.BeforeVersion, s.AggregateVersion = before, before+1
		e, err := identity.NewLifecycleEnvelopeV1(s)
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := e.MarshalBinary()
		parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
		if err != nil || parsed.Record() != s {
			t.Fatal("original unavailable metadata lost", err)
		}
	}
	s := unavailableEpochFixture(t)
	for _, edit := range []func(*identity.LifecycleEnvelopeSpecV1){
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochUnavailable.BeforeVersion = 0 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochUnavailable.BeforeVersion = ^uint64(0) },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion++ },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Actor.Kind = authorization.SubjectUser },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateKind = identity.LifecycleAggregateIdentityV1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusActive },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SiteDisabled.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochPublished.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.ConfigurationChanged.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SecretRotated.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.CacheReset.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.HIBPConfigurationChanged.BeforeVersion = 1 },
	} {
		bad := s
		edit(&bad)
		if value, err := identity.NewLifecycleEnvelopeV1(bad); err == nil || value.Valid() {
			t.Fatal("false or mixed unavailable transition accepted")
		}
	}
}

func TestRiskEpochUnavailableKnownForeignMarkersAndMinorRetention(t *testing.T) {
	creation := canonicalLifecycleFixture(t)
	site := creation
	site.Schema, site.AggregateKind, site.AggregateVersion = identity.LifecycleCaptchaSiteDisabledV1, identity.LifecycleAggregateCaptchaSiteV1, 2
	site.Payload, site.SiteDisabled.BeforeVersion = identity.LifecycleIdentityCreatedPayloadV1{}, 1
	cases := []struct {
		s       identity.LifecycleEnvelopeSpecV1
		fields  map[string][]byte
		foreign []string
	}{
		{creation, map[string][]byte{"status": {0x66, 'a', 'c', 't', 'i', 'v', 'e'}}, []string{"unavailable"}},
		{site, map[string][]byte{"disabled": {0xf5}, "before_version": {1}}, []string{"unavailable"}},
		{canonicalRiskEpochFixture(t), map[string][]byte{"published": {0xf5}, "before_version": {0}}, []string{"unavailable"}},
		{configurationMinorFixture(t), map[string][]byte{"configuration_changed": {0xf5}, "before_version": {1}}, []string{"unavailable"}},
		{secretMinorFixture(t), map[string][]byte{"secret_rotated": {0xf5}, "before_version": {1}}, []string{"unavailable"}},
		{hibpCacheLifecycleFixture(t), map[string][]byte{"cache_reset": {0xf5}, "before_version": {1}}, []string{"unavailable"}},
		{hibpConfigurationFixture(t), map[string][]byte{"hibp_configured": {0xf5}, "before_version": {1}}, []string{"unavailable"}},
		{unavailableEpochFixture(t), map[string][]byte{"unavailable": {0xf5}, "before_version": {1}}, []string{"status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset", "hibp_configured"}},
	}
	for _, minor := range []uint16{0, 1, 2, ^uint16(0)} {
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
			if c.s.Schema != identity.LifecycleRiskEpochUnavailableV1 {
				c.s.EpochUnavailable.BeforeVersion = 1
				if value, err := identity.NewLifecycleEnvelopeV1(c.s); err == nil || value.Valid() {
					t.Fatal("old typed arm admitted unavailable payload")
				}
			}
		}
	}
	s := unavailableEpochFixture(t)
	s.SchemaMinor = 1
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := e.MarshalBinary()
	fields := map[string][]byte{"unavailable": {0xf5}, "before_version": {1}}
	payload := hibpLifecyclePayload(fields)
	fields["x"] = []byte{1}
	future := bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
	parsed, err := identity.ParseLifecycleEnvelopeV1(future)
	if err != nil || parsed.Record() != s {
		t.Fatal("unknown minor changed unavailable metadata", err)
	}
	retained, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(retained, future) {
		t.Fatal("unknown minor bytes rewritten", err)
	}
	falsePayload := map[string][]byte{"unavailable": {0xf4}, "before_version": {1}}
	if value, err := identity.ParseLifecycleEnvelopeV1(bytes.Replace(wire, payload, hibpLifecyclePayload(falsePayload), 1)); err == nil || value.Valid() {
		t.Fatal("false unavailable marker accepted")
	}
}
