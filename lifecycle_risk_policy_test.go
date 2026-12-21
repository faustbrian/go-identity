package identity_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func riskPolicyLifecycleFixture(t testing.TB) identity.LifecycleEnvelopeSpecV1 {
	s := canonicalLifecycleFixture(t)
	s.Schema = identity.LifecycleRiskPolicyChangedV1
	s.AggregateKind = identity.LifecycleAggregateRiskPolicyV1
	s.AggregateVersion = 2
	s.Actor.Kind = authorization.SubjectServiceAccount
	s.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	s.RiskPolicyChanged.BeforeVersion = 1
	return s
}

func TestRiskPolicyLifecycleActualSuccessor(t *testing.T) {
	s := riskPolicyLifecycleFixture(t)
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := e.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
	if err != nil || parsed.Record() != s {
		t.Fatal("original risk policy transition changed", err)
	}
	s.OccurredAtMicroseconds = 0
	catalogWire := expectedLifecycleWire(s, map[string][]byte{"policy_changed": {0xf5}, "before_version": {1}})
	if catalog, err := identity.ParseLifecycleEnvelopeV1(catalogWire); err != nil || catalog.Record() != s {
		t.Fatal("independent catalog risk policy wire rejected", err)
	}
	for _, edit := range []func(*identity.LifecycleEnvelopeSpecV1){
		func(s *identity.LifecycleEnvelopeSpecV1) { s.RiskPolicyChanged.BeforeVersion = 0 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.RiskPolicyChanged.BeforeVersion = ^uint64(0) },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion++ },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Actor.Kind = authorization.SubjectUser },
		func(s *identity.LifecycleEnvelopeSpecV1) {
			s.AggregateKind = identity.LifecycleAggregateHIBPConfigurationV1
		},
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SessionRevoked.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SessionFamilyRevoked.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.HIBPConfigurationChanged.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochUnavailable.BeforeVersion = 1 },
	} {
		invalid := s
		edit(&invalid)
		if v, err := identity.NewLifecycleEnvelopeV1(invalid); err == nil || v.Valid() {
			t.Fatal("mixed or false risk policy transition accepted")
		}
	}
	op := identity.RiskPolicyChangeOperation()
	if err := op.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, edit := range []func(*identity.FeatureOperation){
		func(op *identity.FeatureOperation) { op.Owner = "identity/risk/hibp" },
		func(op *identity.FeatureOperation) { op.SchemaID = "other-v1" },
		func(op *identity.FeatureOperation) { op.SubjectRequirement = identity.FeatureSubjectUser },
	} {
		invalid := op
		edit(&invalid)
		if invalid.Validate() == nil {
			t.Fatal("foreign descriptor aliased policy transition")
		}
	}
}

func TestRiskPolicyLifecycleMixedArmsRejectEveryMinor(t *testing.T) {
	site := canonicalLifecycleFixture(t)
	site.Schema, site.AggregateKind, site.AggregateVersion = identity.LifecycleCaptchaSiteDisabledV1, identity.LifecycleAggregateCaptchaSiteV1, 2
	site.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	site.SiteDisabled.BeforeVersion = 1
	cases := []struct {
		s      identity.LifecycleEnvelopeSpecV1
		fields map[string][]byte
	}{
		{canonicalLifecycleFixture(t), map[string][]byte{"status": {0x66, 'a', 'c', 't', 'i', 'v', 'e'}}},
		{site, map[string][]byte{"disabled": {0xf5}, "before_version": {1}}},
		{configurationMinorFixture(t), map[string][]byte{"configuration_changed": {0xf5}, "before_version": {1}}},
		{canonicalRiskEpochFixture(t), map[string][]byte{"published": {0xf5}, "before_version": {0}}},
		{secretMinorFixture(t), map[string][]byte{"secret_rotated": {0xf5}, "before_version": {1}}},
		{hibpCacheLifecycleFixture(t), map[string][]byte{"cache_reset": {0xf5}, "before_version": {1}}},
		{hibpConfigurationFixture(t), map[string][]byte{"hibp_configured": {0xf5}, "before_version": {1}}},
		{unavailableEpochFixture(t), map[string][]byte{"unavailable": {0xf5}, "before_version": {1}}},
		{sessionRevokedFixture(t), map[string][]byte{"revoked": {0xf5}, "before_version": {1}}},
		{sessionFamilyRevokedFixture(t), map[string][]byte{"revoked": {0xf5}, "before_version": {1}}},
	}
	for _, minor := range []uint16{0, 1, ^uint16(0)} {
		for _, tc := range cases {
			tc.s.SchemaMinor = minor
			e, err := identity.NewLifecycleEnvelopeV1(tc.s)
			if err != nil {
				t.Fatal(err)
			}
			wire, _ := e.MarshalBinary()
			payload := hibpLifecyclePayload(tc.fields)
			if bytes.Count(wire, payload) != 1 {
				t.Fatal("fixture did not select exact payload")
			}
			tc.fields["policy_changed"] = []byte{0xf5}
			mixed := bytes.Replace(wire, payload, hibpLifecyclePayload(tc.fields), 1)
			delete(tc.fields, "policy_changed")
			if v, err := identity.ParseLifecycleEnvelopeV1(mixed); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || v.Valid() {
				t.Fatal("foreign risk marker treated as future minor")
			}
			tc.s.RiskPolicyChanged.BeforeVersion = 1
			if v, err := identity.NewLifecycleEnvelopeV1(tc.s); err == nil || v.Valid() {
				t.Fatal("old typed arm admitted risk policy payload")
			}
		}
	}
}

func TestRiskPolicyLifecycleRejectsForeignWireMarkers(t *testing.T) {
	for _, minor := range []uint16{0, 1, ^uint16(0)} {
		s := riskPolicyLifecycleFixture(t)
		s.SchemaMinor = minor
		e, err := identity.NewLifecycleEnvelopeV1(s)
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := e.MarshalBinary()
		fields := map[string][]byte{"policy_changed": {0xf5}, "before_version": {1}}
		payload := hibpLifecyclePayload(fields)
		for _, marker := range []string{"status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset", "hibp_configured", "unavailable", "revoked"} {
			for _, flag := range []byte{0xf4, 0xf5} {
				fields[marker] = []byte{flag}
				mixed := bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
				delete(fields, marker)
				if v, err := identity.ParseLifecycleEnvelopeV1(mixed); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || v.Valid() {
					t.Fatal("risk policy accepted foreign wire marker", marker, minor)
				}
			}
		}
	}
}

func TestRiskPolicyLifecycleUnknownMinorRetainsOriginal(t *testing.T) {
	s := riskPolicyLifecycleFixture(t)
	s.SchemaMinor = 1
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := e.MarshalBinary()
	fields := map[string][]byte{"policy_changed": {0xf5}, "before_version": {1}}
	payload := hibpLifecyclePayload(fields)
	fields["x"] = []byte{1}
	wire = bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
	parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
	if err != nil || parsed.Record() != s {
		t.Fatal("unknown minor changed known policy", err)
	}
	retained, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(retained, wire) {
		t.Fatal("unknown minor original bytes changed", err)
	}
}
