package identity_test

import (
	"bytes"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func configurationMinorFixture(t *testing.T) identity.LifecycleEnvelopeSpecV1 {
	s := canonicalLifecycleFixture(t)
	s.SchemaMinor = 1
	s.Schema, s.AggregateKind, s.AggregateVersion = identity.LifecycleCaptchaConfigurationChangedV1, identity.LifecycleAggregateCaptchaSiteV1, 2
	s.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	s.ConfigurationChanged.BeforeVersion = 1
	return s
}

func TestCaptchaConfigurationMinorRejectsKnownForeignMarkersReciprocally(t *testing.T) {
	config := configurationMinorFixture(t)
	creation := canonicalLifecycleFixture(t)
	creation.SchemaMinor = 1
	site := creation
	site.Schema, site.AggregateKind, site.AggregateVersion = identity.LifecycleCaptchaSiteDisabledV1, identity.LifecycleAggregateCaptchaSiteV1, 2
	site.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	site.SiteDisabled.BeforeVersion = 1
	epoch := canonicalRiskEpochFixture(t)
	epoch.SchemaMinor = 1
	configPayload := "\xa2\x6ebefore_version\x01\x75configuration_changed\xf5"
	for _, test := range []struct {
		name           string
		spec           identity.LifecycleEnvelopeSpecV1
		payload, mixed string
	}{
		{"config-status", config, configPayload, "\xa3\x66status\x66active\x6ebefore_version\x01\x75configuration_changed\xf5"},
		{"config-disabled", config, configPayload, "\xa3\x68disabled\xf5\x6ebefore_version\x01\x75configuration_changed\xf5"},
		{"config-disabled-false", config, configPayload, "\xa3\x68disabled\xf4\x6ebefore_version\x01\x75configuration_changed\xf5"},
		{"config-published", config, configPayload, "\xa3\x69published\xf5\x6ebefore_version\x01\x75configuration_changed\xf5"},
		{"config-published-false", config, configPayload, "\xa3\x69published\xf4\x6ebefore_version\x01\x75configuration_changed\xf5"},
		{"creation-config", creation, "\xa1\x66status\x66active", "\xa2\x66status\x66active\x75configuration_changed\xf5"},
		{"site-config", site, "\xa2\x68disabled\xf5\x6ebefore_version\x01", "\xa3\x68disabled\xf5\x6ebefore_version\x01\x75configuration_changed\xf5"},
		{"epoch-config", epoch, "\xa2\x69published\xf5\x6ebefore_version\x00", "\xa3\x69published\xf5\x6ebefore_version\x00\x75configuration_changed\xf5"},
	} {
		t.Run(test.name, func(t *testing.T) {
			envelope, err := identity.NewLifecycleEnvelopeV1(test.spec)
			if err != nil {
				t.Fatal(err)
			}
			wire, _ := envelope.MarshalBinary()
			if bytes.Count(wire, []byte(test.payload)) != 1 {
				t.Fatal("fixture did not match canonical payload")
			}
			mixed := bytes.Replace(wire, []byte(test.payload), []byte(test.mixed), 1)
			parsed, err := identity.ParseLifecycleEnvelopeV1(mixed)
			if !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || parsed.Valid() {
				t.Fatal("known foreign configuration union marker accepted as future minor data", err)
			}
		})
	}
}

func TestCaptchaConfigurationMinorRetainsGenuinelyUnknownPayloadBytes(t *testing.T) {
	s := configurationMinorFixture(t)
	envelope, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := envelope.MarshalBinary()
	payload := []byte("\xa2\x6ebefore_version\x01\x75configuration_changed\xf5")
	if bytes.Count(wire, payload) != 1 {
		t.Fatal("fixture did not match canonical payload")
	}
	futurePayload := append([]byte{'\xa3', '\x61', 'x', '\x01'}, payload[1:]...)
	future := bytes.Replace(wire, payload, futurePayload, 1)
	parsed, err := identity.ParseLifecycleEnvelopeV1(future)
	if err != nil || parsed.Record() != s {
		t.Fatal("unknown additive field changed known configuration meaning", err)
	}
	retained, err := parsed.MarshalBinary()
	if err != nil || !bytes.Equal(retained, future) {
		t.Fatal("unknown minor bytes not preserved", err)
	}
}
