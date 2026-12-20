package identity_test

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func secretMinorFixture(t *testing.T) identity.LifecycleEnvelopeSpecV1 {
	s := configurationMinorFixture(t)
	s.Schema = identity.LifecycleCaptchaSecretRotatedV1
	s.ConfigurationChanged = identity.LifecycleCaptchaConfigurationChangedPayloadV1{}
	s.SecretRotated.BeforeVersion = 1
	return s
}
func TestCaptchaSecretMinorRejectsKnownForeignMarkers(t *testing.T) {
	for _, minor := range []uint16{0, 1, ^uint16(0)} {
		s := secretMinorFixture(t)
		s.SchemaMinor = minor
		envelope, err := identity.NewLifecycleEnvelopeV1(s)
		if err != nil {
			t.Fatal(err)
		}
		wire, _ := envelope.MarshalBinary()
		fields := map[string][]byte{"secret_rotated": {0xf5}, "before_version": {1}}
		payload := hibpLifecyclePayload(fields)
		if bytes.Count(wire, payload) != 1 {
			t.Fatal("fixture did not find canonical secret payload")
		}
		for _, marker := range []string{"status", "disabled", "published", "configuration_changed", "cache_reset"} {
			for _, value := range []byte{0xf4, 0xf5} {
				fields[marker] = []byte{value}
				mixed := bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
				delete(fields, marker)
				parsed, err := identity.ParseLifecycleEnvelopeV1(mixed)
				if !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || parsed.Valid() {
					t.Errorf("known foreign marker %s accepted at minor%d", marker, minor)
				}
			}
		}
	}
}
func TestCaptchaSecretMinorPreservesUnknownPayloadBytes(t *testing.T) {
	s := secretMinorFixture(t)
	envelope, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := envelope.MarshalBinary()
	fields := map[string][]byte{"secret_rotated": {0xf5}, "before_version": {1}}
	payload := hibpLifecyclePayload(fields)
	fields["x"] = []byte{1}
	future := bytes.Replace(wire, payload, hibpLifecyclePayload(fields), 1)
	parsed, err := identity.ParseLifecycleEnvelopeV1(future)
	if err != nil || parsed.Record() != s {
		t.Fatal("genuine unknown minor field changed secret meaning", err)
	}
	retained, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(retained, future) {
		t.Fatal("accepted future bytes not retained", err)
	}
}
