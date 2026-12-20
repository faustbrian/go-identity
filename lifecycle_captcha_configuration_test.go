package identity_test

import (
	"bytes"
	identity "github.com/faustbrian/go-identity"
	"testing"
)

func TestCaptchaConfigurationChangedCanonicalCausalUnion(t *testing.T) {
	s := canonicalLifecycleFixture(t)
	s.Schema, s.AggregateKind, s.AggregateVersion = identity.LifecycleCaptchaConfigurationChangedV1, identity.LifecycleAggregateCaptchaSiteV1, 2
	s.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	s.ConfigurationChanged = identity.LifecycleCaptchaConfigurationChangedPayloadV1{BeforeVersion: 1}
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := e.MarshalBinary()
	parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
	if err != nil || parsed.Record() != s {
		t.Fatal("configuration lifecycle roundtrip", err)
	}
	if _, err := identity.ParseLifecycleEnvelopeV1(bytes.Replace(wire, []byte{0xf5}, []byte{0xf4}, 1)); err == nil {
		t.Fatal("false configuration change accepted")
	}
	for _, mutate := range []func(*identity.LifecycleEnvelopeSpecV1){
		func(s *identity.LifecycleEnvelopeSpecV1) { s.ConfigurationChanged.BeforeVersion = 0 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion++ },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SiteDisabled.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochPublished.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusActive },
		func(s *identity.LifecycleEnvelopeSpecV1) {
			s.Schema = identity.LifecycleCaptchaSiteDisabledV1
			s.SiteDisabled.BeforeVersion = 1
		},
		func(s *identity.LifecycleEnvelopeSpecV1) {
			s.Schema = identity.LifecycleRiskEpochPublishedV1
			s.AggregateKind = identity.LifecycleAggregateRiskVelocityEpochV1
			s.EpochPublished.BeforeVersion = 1
		},
	} {
		bad := s
		mutate(&bad)
		if _, err := identity.NewLifecycleEnvelopeV1(bad); err == nil {
			t.Fatal("mixed or noncausal configuration arm accepted")
		}
	}
	op := identity.CaptchaSiteConfigurationChangeOperation()
	if err := op.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := op
	bad.SubjectRequirement = identity.FeatureSubjectUser
	if bad.Validate() == nil {
		t.Fatal("configuration command admitted human subject substitution")
	}
}
