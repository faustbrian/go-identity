package identity_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// Build the catalog wire independently of the selected-arm encoder so missing
// parser support cannot be hidden by a matching encoder omission.
func sessionRevokedCatalogWire(t testing.TB) []byte {
	t.Helper()
	s := canonicalLifecycleFixture(t)
	s.Schema, s.AggregateKind, s.AggregateVersion = "session.revoked.v1", "session", 2
	s.OccurredAtMicroseconds = 0
	return expectedLifecycleWire(s, map[string][]byte{"revoked": {0xf5}, "before_version": {1}})
}

func expectedLifecycleWire(s identity.LifecycleEnvelopeSpecV1, payload map[string][]byte) []byte {
	text := func(s string) []byte {
		if len(s) < 24 {
			return append([]byte{byte(0x60 + len(s))}, []byte(s)...)
		}
		return append([]byte{0x78, byte(len(s))}, []byte(s)...)
	}
	number := func(n uint64) []byte {
		switch {
		case n < 24:
			return []byte{byte(n)}
		case n <= 0xff:
			return []byte{0x18, byte(n)}
		case n <= 0xffff:
			return binary.BigEndian.AppendUint16([]byte{0x19}, uint16(n))
		case n <= 0xffffffff:
			return binary.BigEndian.AppendUint32([]byte{0x1a}, uint32(n))
		default:
			return binary.BigEndian.AppendUint64([]byte{0x1b}, n)
		}
	}
	return hibpLifecyclePayload(map[string][]byte{
		"event_id": text(string(s.EventID)), "schema": text(string(s.Schema)),
		"schema_major": number(uint64(s.SchemaMajor)), "schema_minor": number(uint64(s.SchemaMinor)), "aggregate_kind": text(string(s.AggregateKind)),
		"aggregate_id": text(string(s.AggregateID)), "aggregate_version": number(s.AggregateVersion),
		"tenant_id": text(string(s.TenantID)), "command_id": text(string(s.CommandID)),
		"occurred_at": number(uint64(s.OccurredAtMicroseconds)), "policy_version": number(s.PolicyVersion),
		"actor":          hibpLifecyclePayload(map[string][]byte{"kind": text(string(s.Actor.Kind)), "id": text(string(s.Actor.ID))}),
		"correlation_id": text(string(s.CorrelationID)),
		"payload":        hibpLifecyclePayload(payload),
	})
}

func TestSessionRevokedCatalogWireAccepted(t *testing.T) {
	wire := sessionRevokedCatalogWire(t)
	envelope, err := identity.ParseLifecycleEnvelopeV1(wire)
	if err != nil || !envelope.Valid() {
		t.Fatal("catalog session.revoked.v1 rejected", err)
	}
	if envelope.Record().AggregateVersion != 2 || envelope.Record().Schema != "session.revoked.v1" {
		t.Fatal("session revoke successor or schema changed")
	}
	if envelope.Record().SessionRevoked.BeforeVersion != 1 {
		t.Fatal("native predecessor was not retained")
	}
	retained, err := envelope.MarshalBinary()
	if err != nil || !bytes.Equal(retained, wire) {
		t.Fatal("original catalog bytes changed", err)
	}
	constructed, err := identity.NewLifecycleEnvelopeV1(envelope.Record())
	if err != nil || !bytes.Equal(mustSessionRevokedWire(t, constructed), wire) {
		t.Fatal("typed encoding differs from independent catalog wire", err)
	}
}

func sessionRevokedFixture(t testing.TB) identity.LifecycleEnvelopeSpecV1 {
	t.Helper()
	s := canonicalLifecycleFixture(t)
	s.Schema = identity.LifecycleSessionRevokedV1
	s.AggregateKind = identity.LifecycleAggregateSessionV1
	s.AggregateVersion = 2
	s.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	s.SessionRevoked.BeforeVersion = 1
	return s
}

func TestSessionRevokedTypedRoundTripAndOwnership(t *testing.T) {
	for _, kind := range []authorization.SubjectKind{authorization.SubjectUser, authorization.SubjectAPIKey, authorization.SubjectServiceAccount} {
		for _, before := range []uint64{1, 23, 24, 255, 256, ^uint64(0) - 1} {
			s := sessionRevokedFixture(t)
			s.Actor.Kind = kind
			s.SessionRevoked.BeforeVersion, s.AggregateVersion = before, before+1
			envelope, err := identity.NewLifecycleEnvelopeV1(s)
			if err != nil {
				t.Fatal("valid native transition rejected", err)
			}
			wire, err := envelope.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
			if err != nil || parsed.Record() != s {
				t.Fatal("session revoke identity or transition changed", err)
			}
			retained, _ := parsed.MarshalBinary()
			wire[0] = 0
			projection := parsed.Record()
			projection.SessionRevoked.BeforeVersion = 0
			if parsed.Record() != s || !bytes.Equal(retained, mustSessionRevokedWire(t, parsed)) {
				t.Fatal("caller changed retained event")
			}
		}
	}
}

func mustSessionRevokedWire(t testing.TB, envelope identity.LifecycleEnvelopeV1) []byte {
	t.Helper()
	wire, err := envelope.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestSessionRevokedRejectsInvalidMetadataAndMixedTypedArms(t *testing.T) {
	for name, edit := range map[string]func(*identity.LifecycleEnvelopeSpecV1){
		"zero predecessor": func(s *identity.LifecycleEnvelopeSpecV1) { s.SessionRevoked.BeforeVersion = 0 },
		"overflow predecessor": func(s *identity.LifecycleEnvelopeSpecV1) {
			s.SessionRevoked.BeforeVersion = ^uint64(0)
			s.AggregateVersion = 0
		},
		"unchanged successor":           func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion = s.SessionRevoked.BeforeVersion },
		"gap successor":                 func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion++ },
		"foreign aggregate":             func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateKind = identity.LifecycleAggregateIdentityV1 },
		"foreign schema":                func(s *identity.LifecycleEnvelopeSpecV1) { s.Schema = "session_family.revoked.v1" },
		"unknown major":                 func(s *identity.LifecycleEnvelopeSpecV1) { s.SchemaMajor = 2 },
		"invalid event identity":        func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID = "invalid" },
		"command event alias":           func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID = identity.LifecycleEventID(s.CommandID) },
		"missing policy":                func(s *identity.LifecycleEnvelopeSpecV1) { s.PolicyVersion = 0 },
		"invalid actor":                 func(s *identity.LifecycleEnvelopeSpecV1) { s.Actor.Kind = "anonymous" },
		"creation payload":              func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusActive },
		"site payload":                  func(s *identity.LifecycleEnvelopeSpecV1) { s.SiteDisabled.BeforeVersion = 1 },
		"epoch publication payload":     func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochPublished.BeforeVersion = 1 },
		"captcha configuration payload": func(s *identity.LifecycleEnvelopeSpecV1) { s.ConfigurationChanged.BeforeVersion = 1 },
		"secret payload":                func(s *identity.LifecycleEnvelopeSpecV1) { s.SecretRotated.BeforeVersion = 1 },
		"cache payload":                 func(s *identity.LifecycleEnvelopeSpecV1) { s.CacheReset.BeforeVersion = 1 },
		"hibp configuration payload":    func(s *identity.LifecycleEnvelopeSpecV1) { s.HIBPConfigurationChanged.BeforeVersion = 1 },
		"unavailable payload":           func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochUnavailable.BeforeVersion = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			s := sessionRevokedFixture(t)
			edit(&s)
			if envelope, err := identity.NewLifecycleEnvelopeV1(s); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || envelope.Valid() {
				t.Fatal("invalid or mixed typed event accepted", err)
			}
		})
	}
}

func TestSessionRevokedPayloadMinorAndMalformedWire(t *testing.T) {
	for _, minor := range []uint16{0, 1, ^uint16(0)} {
		s := sessionRevokedFixture(t)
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
					t.Fatal("session revoked accepted foreign marker", foreign, minor)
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
			candidate := bytes.Replace(wire, payload, malformed, 1)
			if parsed, err := identity.ParseLifecycleEnvelopeV1(candidate); err == nil || parsed.Valid() {
				t.Fatal("malformed session payload accepted", minor)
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
			t.Fatal("unknown minor payload bytes or known meaning changed", err)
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

func TestSessionRevokedMarkerRejectedByExistingArms(t *testing.T) {
	site := canonicalLifecycleFixture(t)
	site.Schema = identity.LifecycleCaptchaSiteDisabledV1
	site.AggregateKind = identity.LifecycleAggregateCaptchaSiteV1
	site.AggregateVersion = 2
	site.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	site.SiteDisabled.BeforeVersion = 1
	for _, test := range []struct {
		spec   identity.LifecycleEnvelopeSpecV1
		fields map[string][]byte
	}{
		{canonicalLifecycleFixture(t), map[string][]byte{"status": {0x66, 'a', 'c', 't', 'i', 'v', 'e'}}},
		{site, map[string][]byte{"disabled": {0xf5}, "before_version": {1}}},
		{configurationMinorFixture(t), map[string][]byte{"configuration_changed": {0xf5}, "before_version": {1}}},
		{secretMinorFixture(t), map[string][]byte{"secret_rotated": {0xf5}, "before_version": {1}}},
		{canonicalRiskEpochFixture(t), map[string][]byte{"published": {0xf5}, "before_version": {0}}},
		{unavailableEpochFixture(t), map[string][]byte{"unavailable": {0xf5}, "before_version": {1}}},
		{hibpCacheLifecycleFixture(t), map[string][]byte{"cache_reset": {0xf5}, "before_version": {1}}},
		{hibpConfigurationFixture(t), map[string][]byte{"hibp_configured": {0xf5}, "before_version": {1}}},
	} {
		for _, minor := range []uint16{0, 1, ^uint16(0)} {
			spec := test.spec
			spec.SchemaMinor = minor
			spec.OccurredAtMicroseconds = 0
			t.Run(fmt.Sprintf("%s/minor%d", spec.Schema, minor), func(t *testing.T) {
				envelope, err := identity.NewLifecycleEnvelopeV1(spec)
				if err != nil {
					t.Fatal(err)
				}
				wire, _ := envelope.MarshalBinary()
				original := bytes.Clone(wire)
				if !bytes.Equal(wire, expectedLifecycleWire(spec, test.fields)) {
					t.Fatal("existing canonical encoding changed")
				}
				parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
				if err != nil || parsed.Record() != spec {
					t.Fatal("existing typed arm interpretation changed", err)
				}
				legacyPayload := hibpLifecyclePayload(test.fields)
				if bytes.Count(wire, legacyPayload) != 1 {
					t.Fatal("fixture did not select exact original payload")
				}
				for _, value := range []byte{0xf4, 0xf5} {
					test.fields["revoked"] = []byte{value}
					mixed := bytes.Replace(wire, legacyPayload, hibpLifecyclePayload(test.fields), 1)
					delete(test.fields, "revoked")
					if parsed, err := identity.ParseLifecycleEnvelopeV1(mixed); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || parsed.Valid() {
						t.Fatal("foreign revoked marker accepted", minor, value)
					}
				}
				spec.SessionRevoked.BeforeVersion = 1
				if mixed, err := identity.NewLifecycleEnvelopeV1(spec); err == nil || mixed.Valid() {
					t.Fatal("existing typed arm admitted foreign session payload")
				}
				if !bytes.Equal(mustSessionRevokedWire(t, envelope), original) {
					t.Fatal("existing arm bytes changed")
				}
			})
		}
	}
}

func FuzzSessionRevokedLifecycleV1(f *testing.F) {
	f.Add(sessionRevokedCatalogWire(f))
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
