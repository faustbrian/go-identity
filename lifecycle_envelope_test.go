package identity_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestOptionalLifecycleEventIDPreservesLegacyCreationJSON(t *testing.T) {
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	legacyCommand := struct {
		Binding    identity.CommandBinding
		Status     identity.Status
		Attributes []identity.AttributeUpdate
	}{}
	legacyRequest := struct {
		CommandID     identity.CommandID
		TenantID      identity.TenantID
		UserID        identity.UserID
		SchemaVersion uint32
		Fields        []identity.AttributeUpdate
		ActorScope    authorization.DecisionContext
		CorrelationID string
	}{}
	for _, test := range []struct {
		name     string
		legacy   any
		defaultV any
		selected any
	}{
		{"command", legacyCommand, identity.CreateUserCommand{}, identity.CreateUserCommand{LifecycleEventID: event}},
		{"request", legacyRequest, identity.UserCreateRequest{}, identity.UserCreateRequest{LifecycleEventID: event}},
	} {
		t.Run(test.name, func(t *testing.T) {
			want, err := json.Marshal(test.legacy)
			if err != nil {
				t.Fatal(err)
			}
			got, err := json.Marshal(test.defaultV)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatal("zero canonical selection changed retained legacy JSON", err)
			}
			selected, err := json.Marshal(test.selected)
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(selected, &fields); err != nil {
				t.Fatal(err)
			}
			var retained identity.LifecycleEventID
			if err := json.Unmarshal(fields["LifecycleEventID"], &retained); err != nil || retained != event {
				t.Fatal("selected original event identity was not serialized", err)
			}
		})
	}
}

func canonicalLifecycleFixture(t testing.TB) identity.LifecycleEnvelopeSpecV1 {
	t.Helper()
	event, err := identity.NewLifecycleEventID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return identity.LifecycleEnvelopeSpecV1{
		EventID: event, Schema: identity.LifecycleIdentityCreatedV1, SchemaMajor: 1,
		AggregateKind: identity.LifecycleAggregateIdentityV1,
		AggregateID:   "AQEBAQEBAQEBAQEBAQEBAQ", AggregateVersion: 1,
		TenantID: "AgICAgICAgICAgICAgICAg", CommandID: command,
		OccurredAtMicroseconds: time.Date(2026, 12, 20, 0, 0, 0, 123000, time.UTC).UnixMicro(), PolicyVersion: 9,
		Actor:         identity.LifecycleActorV1{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"},
		CorrelationID: command, Payload: identity.LifecycleIdentityCreatedPayloadV1{Status: identity.StatusActive},
	}
}

func TestLifecycleEnvelopeCanonicalRoundTripAndOwnership(t *testing.T) {
	spec := canonicalLifecycleFixture(t)
	envelope, err := identity.NewLifecycleEnvelopeV1(spec)
	if err != nil || !envelope.Valid() {
		t.Fatal("current typed lifecycle construction", err)
	}
	wire, err := envelope.MarshalBinary()
	if err != nil || len(wire) > 4096 || len(wire) == 0 || wire[0] != 0xae {
		t.Fatal("bounded canonical map", err)
	}
	parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
	if err != nil || parsed.Record() != spec {
		t.Fatal("canonical round trip", err)
	}
	copyWire, _ := parsed.MarshalBinary()
	if !bytes.Equal(copyWire, wire) {
		t.Fatal("canonical wire changed")
	}
	wire[0] = 0
	copyWire[0] = 0
	unchanged, _ := parsed.MarshalBinary()
	if unchanged[0] != 0xae {
		t.Fatal("caller mutation changed retained event")
	}
	if fmt.Sprintf("%#v", envelope) != "identity.LifecycleEnvelopeV1(redacted)" {
		t.Fatal("pseudonymous metadata escaped ordinary formatting")
	}
}

func TestLifecycleEnvelopeRejectsInvalidOrUnsupportedInput(t *testing.T) {
	for _, mutate := range []func(*identity.LifecycleEnvelopeSpecV1){
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID = "bad" },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EventID = identity.LifecycleEventID(s.CommandID) },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.TenantID = "another-tenant" },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Schema = "identity.future.v1" },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SchemaMajor = 2 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion = 2 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Actor.Kind = "anonymous" },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.PolicyVersion = 0 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusSuspended },
	} {
		spec := canonicalLifecycleFixture(t)
		mutate(&spec)
		if envelope, err := identity.NewLifecycleEnvelopeV1(spec); !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || envelope.Valid() {
			t.Fatal("invalid event accepted", err)
		}
	}
	valid, _ := identity.NewLifecycleEnvelopeV1(canonicalLifecycleFixture(t))
	wire, _ := valid.MarshalBinary()
	for _, candidate := range [][]byte{nil, wire[:len(wire)-1], append(bytes.Clone(wire), 0), append([]byte{0xbf}, wire[1:]...)} {
		if envelope, err := identity.ParseLifecycleEnvelopeV1(candidate); err == nil || envelope.Valid() {
			t.Fatal("malformed canonical wire accepted")
		}
	}
}

func TestLifecycleEnvelopeCanonicalMinorCompatibility(t *testing.T) {
	spec := canonicalLifecycleFixture(t)
	spec.SchemaMinor = 1
	envelope, _ := identity.NewLifecycleEnvelopeV1(spec)
	wire, _ := envelope.MarshalBinary()
	// The one-byte optional key sorts before all current required keys.
	future := append([]byte{0xaf, 0x61, 'x', 0x01}, wire[1:]...)
	parsed, err := identity.ParseLifecycleEnvelopeV1(future)
	if err != nil || parsed.Record() != spec {
		t.Fatal("additive minor field changed the known creation arm", err)
	}
	retained, _ := parsed.MarshalBinary()
	if !bytes.Equal(retained, future) {
		t.Fatal("accepted minor bytes were not retained")
	}
	current := bytes.Clone(future)
	minor := bytes.Index(current, []byte("schema_minor")) + len("schema_minor")
	current[minor] = 0
	oversize := append([]byte{0xaf, 0x61, 'x', 0x79, 0x01, 0x01}, bytes.Repeat([]byte{'a'}, 257)...)
	oversize = append(oversize, wire[1:]...)
	for _, candidate := range [][]byte{
		current,
		append([]byte{0xb8, 0x0e}, wire[1:]...), // Non-shortest map size.
		append(append([]byte{0xaf}, wire[1:]...), 0x61, 'x', 0x01),     // Unordered key.
		append([]byte{0xaf, 0x61, 'x', 0xf9, 0x00, 0x00}, wire[1:]...), // Float.
		oversize,
	} {
		if parsed, err := identity.ParseLifecycleEnvelopeV1(candidate); err == nil || parsed.Valid() {
			t.Fatal("noncanonical or unbounded minor field accepted")
		}
	}
}

func FuzzLifecycleEnvelopeV1(f *testing.F) {
	valid, err := identity.NewLifecycleEnvelopeV1(canonicalLifecycleFixture(f))
	if err != nil {
		f.Fatal(err)
	}
	wire, _ := valid.MarshalBinary()
	f.Add(wire)
	f.Add([]byte{})
	f.Add([]byte{0xbf})
	f.Fuzz(func(t *testing.T, wire []byte) {
		parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
		if err != nil {
			if parsed.Valid() {
				t.Fatal("invalid input returned a usable envelope")
			}
			return
		}
		owned, err := parsed.MarshalBinary()
		if err != nil || !bytes.Equal(owned, wire) {
			t.Fatal("accepted canonical bytes changed", err)
		}
		if restored, err := identity.ParseLifecycleEnvelopeV1(owned); err != nil || restored.Record() != parsed.Record() {
			t.Fatal("accepted envelope did not remain parseable", err)
		}
	})
}
