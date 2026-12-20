package identity_test

import (
	"bytes"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestCaptchaSecretRotationHasCausalClosedEnvelope(t *testing.T) {
	s := configurationMinorFixture(t)
	s.SchemaMinor = 0
	s.Schema = identity.LifecycleCaptchaSecretRotatedV1
	s.ConfigurationChanged = identity.LifecycleCaptchaConfigurationChangedPayloadV1{}
	s.SecretRotated = identity.LifecycleCaptchaSecretRotatedPayloadV1{BeforeVersion: 1}
	envelope, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := envelope.MarshalBinary()
	parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
	if err != nil || parsed.Record() != s {
		t.Fatal("secret rotation canonical roundtrip", err)
	}
	if _, err := identity.ParseLifecycleEnvelopeV1(bytes.Replace(wire, []byte{0xf5}, []byte{0xf4}, 1)); err == nil {
		t.Fatal("false secret rotation accepted")
	}
	for _, mutate := range []func(*identity.LifecycleEnvelopeSpecV1){
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion++ },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SecretRotated.BeforeVersion = 0 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusActive },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.ConfigurationChanged.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SiteDisabled.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochPublished.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.CacheReset.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) {
			s.Schema = identity.LifecycleCaptchaConfigurationChangedV1
			s.ConfigurationChanged.BeforeVersion = 1
		},
	} {
		bad := s
		mutate(&bad)
		if _, err := identity.NewLifecycleEnvelopeV1(bad); err == nil {
			t.Fatal("mixed or noncausal secret rotation accepted")
		}
	}
	hibp := s
	hibp.Schema, hibp.AggregateKind = identity.LifecycleHIBPCacheResetV1, identity.LifecycleAggregateHIBPConfigurationV1
	hibp.CacheReset.BeforeVersion = 1
	if _, err := identity.NewLifecycleEnvelopeV1(hibp); err == nil {
		t.Fatal("HIBP cache reset admitted an active provider-secret arm")
	}
	op := identity.CaptchaSiteSecretRotateOperation()
	if err := op.Validate(); err != nil {
		t.Fatal(err)
	}
	op.SubjectRequirement = identity.FeatureSubjectUser
	if op.Validate() == nil {
		t.Fatal("human namespace substituted for native site")
	}
}
