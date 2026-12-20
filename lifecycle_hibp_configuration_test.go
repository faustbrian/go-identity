package identity_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func hibpConfigurationFixture(t testing.TB) identity.LifecycleEnvelopeSpecV1 {
	s := hibpCacheLifecycleFixture(t)
	s.Schema = identity.LifecycleHIBPConfigurationChangedV1
	s.CacheReset = identity.LifecycleHIBPCacheResetPayloadV1{}
	s.HIBPConfigurationChanged = identity.LifecycleHIBPConfigurationChangedPayloadV1{BeforeVersion: 1}
	return s
}

func TestHIBPConfigurationCanonicalActualSuccessor(t *testing.T) {
	s := hibpConfigurationFixture(t)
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
		t.Fatal("configuration event changed original metadata", err)
	}
	for _, edit := range []func(*identity.LifecycleEnvelopeSpecV1){
		func(s *identity.LifecycleEnvelopeSpecV1) { s.HIBPConfigurationChanged.BeforeVersion = 0 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.HIBPConfigurationChanged.BeforeVersion = ^uint64(0) },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion++ },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Actor.Kind = authorization.SubjectUser },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateKind = identity.LifecycleAggregateCaptchaSiteV1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.CacheReset.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SecretRotated.BeforeVersion = 1 },
	} {
		invalid := s
		edit(&invalid)
		if v, err := identity.NewLifecycleEnvelopeV1(invalid); err == nil || v.Valid() {
			t.Fatal("mixed or false configuration transition accepted")
		}
	}
	op := identity.HIBPConfigurationChangeOperation()
	if err := op.Validate(); err != nil {
		t.Fatal(err)
	}
	op.Owner = "identity/password"
	if err := op.Validate(); err == nil {
		t.Fatal("foreign descriptor aliased native provider change")
	}
}

func TestHIBPConfigurationKnownMarkersRejectAtEveryMinor(t *testing.T) {
	creation := canonicalLifecycleFixture(t)
	site := creation
	site.Schema = identity.LifecycleCaptchaSiteDisabledV1
	site.AggregateKind = identity.LifecycleAggregateCaptchaSiteV1
	site.AggregateVersion = 2
	site.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	site.SiteDisabled.BeforeVersion = 1
	for _, minor := range []uint16{0, 1, 2, ^uint16(0)} {
		for _, p := range []struct {
			s       identity.LifecycleEnvelopeSpecV1
			fields  map[string][]byte
			foreign []string
		}{
			{creation, map[string][]byte{"status": {0x66, 'a', 'c', 't', 'i', 'v', 'e'}}, []string{"hibp_configured"}},
			{site, map[string][]byte{"disabled": {0xf5}, "before_version": {1}}, []string{"hibp_configured"}},
			{configurationMinorFixture(t), map[string][]byte{"configuration_changed": {0xf5}, "before_version": {1}}, []string{"hibp_configured"}},
			{canonicalRiskEpochFixture(t), map[string][]byte{"published": {0xf5}, "before_version": {0}}, []string{"hibp_configured"}},
			{secretMinorFixture(t), map[string][]byte{"secret_rotated": {0xf5}, "before_version": {1}}, []string{"hibp_configured"}},
			{hibpCacheLifecycleFixture(t), map[string][]byte{"cache_reset": {0xf5}, "before_version": {1}}, []string{"hibp_configured"}},
			{hibpConfigurationFixture(t), map[string][]byte{"hibp_configured": {0xf5}, "before_version": {1}}, []string{"status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset"}},
		} {
			p.s.SchemaMinor = minor
			v, err := identity.NewLifecycleEnvelopeV1(p.s)
			if err != nil {
				t.Fatal(err)
			}
			wire, _ := v.MarshalBinary()
			payload := hibpLifecyclePayload(p.fields)
			if bytes.Count(wire, payload) != 1 {
				t.Fatal("payload fixture did not select exact bytes")
			}
			for _, marker := range p.foreign {
				for _, flag := range []byte{0xf4, 0xf5} {
					p.fields[marker] = []byte{flag}
					mixed := bytes.Replace(wire, payload, hibpLifecyclePayload(p.fields), 1)
					delete(p.fields, marker)
					if value, err := identity.ParseLifecycleEnvelopeV1(mixed); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || value.Valid() {
						t.Fatal("known foreign marker treated as future minor", marker, minor)
					}
				}
			}
			if p.s.Schema != identity.LifecycleHIBPConfigurationChangedV1 {
				p.s.HIBPConfigurationChanged.BeforeVersion = 1
				if v, err := identity.NewLifecycleEnvelopeV1(p.s); err == nil || v.Valid() {
					t.Fatal("old typed arm admitted mixed provider configuration")
				}
			}
		}
	}
}

func TestHIBPConfigurationUnknownMinorRetainsOriginalBytes(t *testing.T) {
	s := hibpConfigurationFixture(t)
	s.SchemaMinor = 1
	v, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := v.MarshalBinary()
	fields := map[string][]byte{"hibp_configured": {0xf5}, "before_version": {1}}
	payload := hibpLifecyclePayload(fields)
	fields["x"] = []byte{1}
	wire = bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
	parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
	if err != nil || parsed.Record() != s {
		t.Fatal("unknown minor changed known configuration", err)
	}
	retained, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(retained, wire) {
		t.Fatal("unknown canonical minor bytes were rewritten", err)
	}
}

func FuzzHIBPConfigurationLifecycleV1(f *testing.F) {
	valid, err := identity.NewLifecycleEnvelopeV1(hibpConfigurationFixture(f))
	if err != nil {
		f.Fatal(err)
	}
	wire, err := valid.MarshalBinary()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(wire)
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := identity.ParseLifecycleEnvelopeV1(data)
		if err != nil {
			if parsed.Valid() {
				t.Fatal("invalid bytes yielded usable configuration metadata")
			}
			return
		}
		retained, err := parsed.MarshalBinary()
		if err != nil || !bytes.Equal(retained, data) {
			t.Fatal("accepted event changed original canonical bytes")
		}
		if restored, err := identity.ParseLifecycleEnvelopeV1(retained); err != nil || restored.Record() != parsed.Record() {
			t.Fatal("accepted event cannot round trip")
		}
	})
}
