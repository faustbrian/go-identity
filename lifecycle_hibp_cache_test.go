package identity_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func hibpCacheLifecycleFixture(t testing.TB) identity.LifecycleEnvelopeSpecV1 {
	s := canonicalLifecycleFixture(t)
	s.Schema, s.AggregateKind, s.AggregateVersion = identity.LifecycleHIBPCacheResetV1, identity.LifecycleAggregateHIBPConfigurationV1, 2
	s.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	s.CacheReset = identity.LifecycleHIBPCacheResetPayloadV1{BeforeVersion: 1}
	return s
}

func TestHIBPCacheResetLifecycleCanonicalContract(t *testing.T) {
	s := hibpCacheLifecycleFixture(t)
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
		t.Fatal("typed HIBP reset round trip changed its original metadata", err)
	}
	for _, edit := range []func(*identity.LifecycleEnvelopeSpecV1){
		func(s *identity.LifecycleEnvelopeSpecV1) { s.CacheReset.BeforeVersion = 0 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.CacheReset.BeforeVersion = ^uint64(0) },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion = 3 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateKind = identity.LifecycleAggregateIdentityV1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Actor.Kind = authorization.SubjectUser },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusActive },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SiteDisabled.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.ConfigurationChanged.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochPublished.BeforeVersion = 1 },
	} {
		invalid := s
		edit(&invalid)
		if e, err := identity.NewLifecycleEnvelopeV1(invalid); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || e.Valid() {
			t.Fatal("invalid or mixed HIBP reset accepted", err)
		}
	}
	op := identity.HIBPCacheResetOperation()
	if err := op.Validate(); err != nil {
		t.Fatal("exact native record operation unavailable", err)
	}
	op.Owner = "identity/password"
	if err := op.Validate(); err == nil {
		t.Fatal("foreign descriptor aliased native cache-reset operation")
	}
}

// Small independent fixture encoder for these finite flat payloads. Keys are
// all shorter than24 bytes; production parsing still owns all wire admission.
func hibpLifecyclePayload(fields map[string][]byte) []byte {
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b string) int {
		if len(a) < len(b) {
			return -1
		}
		if len(a) > len(b) {
			return 1
		}
		return bytes.Compare([]byte(a), []byte(b))
	})
	wire := []byte{0xa0 + byte(len(keys))}
	for _, key := range keys {
		wire = append(wire, 0x60+byte(len(key)))
		wire = append(wire, key...)
		wire = append(wire, fields[key]...)
	}
	return wire
}

func TestHIBPCacheResetKnownMarkersRejectReciprocallyAtEveryMinor(t *testing.T) {
	creation := canonicalLifecycleFixture(t)
	site := creation
	site.Schema, site.AggregateKind, site.AggregateVersion = identity.LifecycleCaptchaSiteDisabledV1, identity.LifecycleAggregateCaptchaSiteV1, 2
	site.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	site.SiteDisabled.BeforeVersion = 1
	config := configurationMinorFixture(t)
	epoch := canonicalRiskEpochFixture(t)
	hibp := hibpCacheLifecycleFixture(t)
	for _, minor := range []uint16{0, 1, 2, ^uint16(0)} {
		for _, profile := range []struct {
			spec    identity.LifecycleEnvelopeSpecV1
			fields  map[string][]byte
			foreign []string
		}{
			{creation, map[string][]byte{"status": {0x66, 'a', 'c', 't', 'i', 'v', 'e'}}, []string{"cache_reset", "secret_rotated"}},
			{site, map[string][]byte{"disabled": {0xf5}, "before_version": {1}}, []string{"cache_reset", "secret_rotated"}},
			{config, map[string][]byte{"configuration_changed": {0xf5}, "before_version": {1}}, []string{"cache_reset", "secret_rotated"}},
			{epoch, map[string][]byte{"published": {0xf5}, "before_version": {0}}, []string{"cache_reset", "secret_rotated"}},
			{hibp, map[string][]byte{"cache_reset": {0xf5}, "before_version": {1}}, []string{"status", "disabled", "published", "configuration_changed", "secret_rotated"}},
		} {
			s := profile.spec
			s.SchemaMinor = minor
			e, err := identity.NewLifecycleEnvelopeV1(s)
			if err != nil {
				t.Fatal(err)
			}
			wire, _ := e.MarshalBinary()
			payload := hibpLifecyclePayload(profile.fields)
			if bytes.Count(wire, payload) != 1 {
				t.Fatal("fixture did not find exact payload")
			}
			for _, marker := range profile.foreign {
				for _, value := range []byte{0xf4, 0xf5} {
					profile.fields[marker] = []byte{value}
					mixed := bytes.Replace(wire, payload, hibpLifecyclePayload(profile.fields), 1)
					delete(profile.fields, marker)
					if e, err := identity.ParseLifecycleEnvelopeV1(mixed); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || e.Valid() {
						t.Fatalf("known foreign marker %s accepted at minor%d", marker, minor)
					}
				}
			}
		}
	}
}

func TestHIBPCacheResetPreservesUnknownMinorBytes(t *testing.T) {
	s := hibpCacheLifecycleFixture(t)
	s.SchemaMinor = 1
	e, _ := identity.NewLifecycleEnvelopeV1(s)
	wire, _ := e.MarshalBinary()
	fields := map[string][]byte{"cache_reset": {0xf5}, "before_version": {1}}
	payload := hibpLifecyclePayload(fields)
	fields["x"] = []byte{1}
	future := bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
	parsed, err := identity.ParseLifecycleEnvelopeV1(future)
	if err != nil || parsed.Record() != s {
		t.Fatal("unknown minor field changed exact known HIBP reset", err)
	}
	retained, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(retained, future) {
		t.Fatal("future minor bytes not preserved", err)
	}
}

func FuzzHIBPCacheResetLifecycleV1(f *testing.F) {
	valid, err := identity.NewLifecycleEnvelopeV1(hibpCacheLifecycleFixture(f))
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
				t.Fatal("invalid bytes yielded usable event")
			}
			return
		}
		retained, err := parsed.MarshalBinary()
		if err != nil || !bytes.Equal(retained, data) {
			t.Fatal("accepted event changed original canonical bytes", err)
		}
		if restored, err := identity.ParseLifecycleEnvelopeV1(retained); err != nil || restored.Record() != parsed.Record() {
			t.Fatal("accepted event cannot round trip", err)
		}
	})
}
