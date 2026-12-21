package identity_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Supply the catalog bytes independently of the selected encoder so a matching
// encoder/parser omission cannot make the unsupported family event look valid.
func TestSessionFamilyRevokedCatalogWireAccepted(t *testing.T) {
	s := canonicalLifecycleFixture(t)
	s.Schema, s.AggregateKind, s.AggregateVersion = "session_family.revoked.v1", "session_family", 2
	s.Actor.Kind = authorization.SubjectServiceAccount
	s.OccurredAtMicroseconds = 0
	wire := expectedLifecycleWire(s, map[string][]byte{"revoked": {0xf5}, "before_version": {1}})
	envelope, err := identity.ParseLifecycleEnvelopeV1(wire)
	if err != nil || !envelope.Valid() {
		t.Fatal("catalog session_family.revoked.v1 rejected", err)
	}
	if envelope.Record().Schema != s.Schema || envelope.Record().AggregateKind != s.AggregateKind || envelope.Record().AggregateVersion != 2 {
		t.Fatal("family schema or causal successor changed")
	}
	if envelope.Record().SessionFamilyRevoked.BeforeVersion != 1 || envelope.Record().SessionRevoked != (identity.LifecycleSessionRevokedPayloadV1{}) {
		t.Fatal("family predecessor was lost or interpreted as a single-session payload")
	}
	retained, err := envelope.MarshalBinary()
	if err != nil || !bytes.Equal(retained, wire) {
		t.Fatal("original catalog bytes changed", err)
	}
	constructed, err := identity.NewLifecycleEnvelopeV1(envelope.Record())
	if err != nil || !bytes.Equal(mustSessionRevokedWire(t, constructed), wire) {
		t.Fatal("typed encoding differs from independent family catalog wire", err)
	}
}

func sessionFamilyRevokedFixture(t testing.TB) identity.LifecycleEnvelopeSpecV1 {
	t.Helper()
	s := canonicalLifecycleFixture(t)
	s.Schema = identity.LifecycleSessionFamilyRevokedV1
	s.AggregateKind = identity.LifecycleAggregateSessionFamilyV1
	s.AggregateVersion = 2
	s.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	s.SessionFamilyRevoked.BeforeVersion = 1
	return s
}

func TestSessionFamilyRevokedTypedRoundTripAndOwnership(t *testing.T) {
	for _, before := range []uint64{1, 23, 24, 255, 256, ^uint64(0) - 1} {
		s := sessionFamilyRevokedFixture(t)
		s.SessionFamilyRevoked.BeforeVersion, s.AggregateVersion = before, before+1
		envelope, err := identity.NewLifecycleEnvelopeV1(s)
		if err != nil {
			t.Fatal("valid family transition rejected", err)
		}
		wire := mustSessionRevokedWire(t, envelope)
		parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
		if err != nil || parsed.Record() != s {
			t.Fatal("family identity or transition changed", err)
		}
		retained := bytes.Clone(wire)
		wire[0] = 0
		projection := parsed.Record()
		projection.SessionFamilyRevoked.BeforeVersion = 0
		if parsed.Record() != s || !bytes.Equal(mustSessionRevokedWire(t, parsed), retained) {
			t.Fatal("caller changed retained family event")
		}
		if fmt.Sprintf("%#v", parsed) != "identity.LifecycleEnvelopeV1(redacted)" {
			t.Fatal("family scope escaped formatting")
		}
		if _, err := parsed.MarshalJSON(); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) {
			t.Fatal("family event admitted an alternate JSON profile", err)
		}
	}
}

func TestSessionFamilyRevokedRejectsInvalidMetadataAndMixedArms(t *testing.T) {
	for name, edit := range map[string]func(*identity.LifecycleEnvelopeSpecV1){
		"zero predecessor": func(s *identity.LifecycleEnvelopeSpecV1) { s.SessionFamilyRevoked.BeforeVersion = 0 },
		"overflow predecessor": func(s *identity.LifecycleEnvelopeSpecV1) {
			s.SessionFamilyRevoked.BeforeVersion = ^uint64(0)
			s.AggregateVersion = 0
		},
		"unchanged successor":      func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion = 1 },
		"gap successor":            func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion = 3 },
		"single-session aggregate": func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateKind = identity.LifecycleAggregateSessionV1 },
		"single-session schema":    func(s *identity.LifecycleEnvelopeSpecV1) { s.Schema = identity.LifecycleSessionRevokedV1 },
		"unknown major":            func(s *identity.LifecycleEnvelopeSpecV1) { s.SchemaMajor = 2 },
		"invalid event":            func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID = "invalid" },
		"command event alias":      func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID = identity.LifecycleEventID(s.CommandID) },
		"missing policy":           func(s *identity.LifecycleEnvelopeSpecV1) { s.PolicyVersion = 0 },
		"invalid actor":            func(s *identity.LifecycleEnvelopeSpecV1) { s.Actor.Kind = "anonymous" },
		"creation payload":         func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusActive },
		"site payload":             func(s *identity.LifecycleEnvelopeSpecV1) { s.SiteDisabled.BeforeVersion = 1 },
		"epoch payload":            func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochPublished.BeforeVersion = 1 },
		"captcha configuration":    func(s *identity.LifecycleEnvelopeSpecV1) { s.ConfigurationChanged.BeforeVersion = 1 },
		"secret payload":           func(s *identity.LifecycleEnvelopeSpecV1) { s.SecretRotated.BeforeVersion = 1 },
		"cache payload":            func(s *identity.LifecycleEnvelopeSpecV1) { s.CacheReset.BeforeVersion = 1 },
		"HIBP configuration":       func(s *identity.LifecycleEnvelopeSpecV1) { s.HIBPConfigurationChanged.BeforeVersion = 1 },
		"unavailable payload":      func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochUnavailable.BeforeVersion = 1 },
		"single-session payload":   func(s *identity.LifecycleEnvelopeSpecV1) { s.SessionRevoked.BeforeVersion = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			s := sessionFamilyRevokedFixture(t)
			edit(&s)
			if envelope, err := identity.NewLifecycleEnvelopeV1(s); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || envelope.Valid() {
				t.Fatal("invalid or mixed family event accepted", err)
			}
		})
	}
}

func TestSessionFamilyRevokedKeepsExistingArmsExclusive(t *testing.T) {
	site := canonicalLifecycleFixture(t)
	site.Schema, site.AggregateKind, site.AggregateVersion = identity.LifecycleCaptchaSiteDisabledV1, identity.LifecycleAggregateCaptchaSiteV1, 2
	site.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	site.SiteDisabled.BeforeVersion = 1
	for _, s := range []identity.LifecycleEnvelopeSpecV1{
		canonicalLifecycleFixture(t), site, canonicalRiskEpochFixture(t), configurationMinorFixture(t), secretMinorFixture(t),
		hibpCacheLifecycleFixture(t), hibpConfigurationFixture(t), unavailableEpochFixture(t), sessionRevokedFixture(t),
	} {
		t.Run(string(s.Schema), func(t *testing.T) {
			envelope, err := identity.NewLifecycleEnvelopeV1(s)
			if err != nil {
				t.Fatal(err)
			}
			wire := mustSessionRevokedWire(t, envelope)
			parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
			if err != nil || parsed.Record() != s {
				t.Fatal("existing interpretation changed", err)
			}
			s.SessionFamilyRevoked.BeforeVersion = 1
			if mixed, err := identity.NewLifecycleEnvelopeV1(s); err == nil || mixed.Valid() {
				t.Fatal("existing arm admitted foreign family payload")
			}
			if !bytes.Equal(mustSessionRevokedWire(t, envelope), wire) {
				t.Fatal("existing bytes changed")
			}
		})
	}
}

func TestSessionFamilyRevokedMinorAndMalformedWire(t *testing.T) {
	for _, minor := range []uint16{0, 1, ^uint16(0)} {
		s := sessionFamilyRevokedFixture(t)
		s.SchemaMinor = minor
		envelope, err := identity.NewLifecycleEnvelopeV1(s)
		if err != nil {
			t.Fatal(err)
		}
		wire := mustSessionRevokedWire(t, envelope)
		fields := map[string][]byte{"revoked": {0xf5}, "before_version": {1}}
		payload := hibpLifecyclePayload(fields)
		for _, foreign := range []string{"status", "disabled", "published", "configuration_changed", "secret_rotated", "cache_reset", "hibp_configured", "unavailable"} {
			for _, value := range []byte{0xf4, 0xf5} {
				fields[foreign] = []byte{value}
				mixed := bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
				delete(fields, foreign)
				if parsed, err := identity.ParseLifecycleEnvelopeV1(mixed); err == nil || parsed.Valid() {
					t.Fatal("foreign payload marker accepted", foreign, minor)
				}
			}
		}
		for _, malformed := range [][]byte{
			hibpLifecyclePayload(map[string][]byte{"revoked": {0xf4}, "before_version": {1}}),
			hibpLifecyclePayload(map[string][]byte{"revoked": {0xf5}}),
			hibpLifecyclePayload(map[string][]byte{"before_version": {1}}),
			hibpLifecyclePayload(map[string][]byte{"revoked": {0xf5}, "before_version": {0}}),
			hibpLifecyclePayload(map[string][]byte{"revoked": {0xf5}, "before_version": {0x61, '1'}}),
			hibpLifecyclePayload(map[string][]byte{"revoked": {0xf5}, "before_version": {0x18, 1}}),
			append([]byte{0xa3, 0x67, 'r', 'e', 'v', 'o', 'k', 'e', 'd', 0xf5}, payload[1:]...),
			append(append([]byte{0xbf}, payload[1:]...), 0xff),
		} {
			if parsed, err := identity.ParseLifecycleEnvelopeV1(bytes.Replace(wire, payload, malformed, 1)); err == nil || parsed.Valid() {
				t.Fatal("malformed family payload accepted", minor)
			}
		}
		fields["x"] = []byte{1}
		future := bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
		parsed, err := identity.ParseLifecycleEnvelopeV1(future)
		if minor == 0 {
			if err == nil || parsed.Valid() {
				t.Fatal("minor zero admitted unknown payload field")
			}
		} else if err != nil || parsed.Record() != s || !bytes.Equal(mustSessionRevokedWire(t, parsed), future) {
			t.Fatal("unknown minor bytes or known meaning changed", err)
		}
		future = append([]byte{0xaf, 0x61, 'x', 1}, wire[1:]...)
		parsed, err = identity.ParseLifecycleEnvelopeV1(future)
		if minor == 0 {
			if err == nil || parsed.Valid() {
				t.Fatal("minor zero admitted unknown envelope field")
			}
		} else if err != nil || parsed.Record() != s || !bytes.Equal(mustSessionRevokedWire(t, parsed), future) {
			t.Fatal("unknown minor envelope bytes or known meaning changed", err)
		}
	}
}

func FuzzSessionFamilyRevokedLifecycleV1(f *testing.F) {
	s := sessionFamilyRevokedFixture(f)
	envelope, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(mustSessionRevokedWire(f, envelope))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := identity.ParseLifecycleEnvelopeV1(data)
		if err != nil {
			if parsed.Valid() {
				t.Fatal("rejected event yielded a usable envelope")
			}
			return
		}
		retained := mustSessionRevokedWire(t, parsed)
		if !bytes.Equal(retained, data) {
			t.Fatal("accepted canonical bytes changed")
		}
		restored, err := identity.ParseLifecycleEnvelopeV1(retained)
		if err != nil || restored.Record() != parsed.Record() {
			t.Fatal("accepted event could not round trip", err)
		}
	})
}
