package identity_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func canonicalRiskEpochFixture(t *testing.T) identity.LifecycleEnvelopeSpecV1 {
	t.Helper()
	s := canonicalLifecycleFixture(t)
	s.Schema = identity.LifecycleRiskEpochPublishedV1
	s.AggregateKind = identity.LifecycleAggregateRiskVelocityEpochV1
	s.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	s.EpochPublished = identity.LifecycleRiskEpochPublishedPayloadV1{BeforeVersion: 0}
	return s
}

func TestRiskEpochPublishedCanonicalLifecycle(t *testing.T) {
	for _, before := range []uint64{0, 1, 7, ^uint64(0) - 1} {
		s := canonicalRiskEpochFixture(t)
		s.EpochPublished.BeforeVersion, s.AggregateVersion = before, before+1
		e, err := identity.NewLifecycleEnvelopeV1(s)
		if err != nil {
			t.Fatal("actual monotonic publication revision rejected", err)
		}
		wire, err := e.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
		if err != nil || parsed.Record() != s {
			t.Fatal("canonical epoch publication lost original metadata/revision", err)
		}
		flag := append([]byte{0x69}, []byte("published")...)
		flag = append(flag, 0xf5)
		at := bytes.Index(wire, flag)
		if at < 0 {
			t.Fatal("closed published=true payload missing")
		}
		wire[at+len(flag)-1] = 0xf4
		if _, err := identity.ParseLifecycleEnvelopeV1(wire); err == nil {
			t.Fatal("false publication accepted")
		}
	}
}

func TestRiskEpochPublishedLifecycleRejectsMixedArmsAndFalseRevision(t *testing.T) {
	for _, alter := range []func(*identity.LifecycleEnvelopeSpecV1){
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion = 2 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.EpochPublished.BeforeVersion = ^uint64(0) },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusActive },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SiteDisabled.BeforeVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Actor.Kind = authorization.SubjectUser },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SchemaMajor = 2 },
	} {
		s := canonicalRiskEpochFixture(t)
		alter(&s)
		if _, err := identity.NewLifecycleEnvelopeV1(s); err == nil {
			t.Fatal("mixed/unsupported epoch publication accepted")
		}
	}
	creation := canonicalLifecycleFixture(t)
	creation.EpochPublished.BeforeVersion = 1
	if _, err := identity.NewLifecycleEnvelopeV1(creation); err == nil {
		t.Fatal("creation admitted epoch arm")
	}
	site := canonicalRiskEpochFixture(t)
	site.Schema, site.AggregateKind = identity.LifecycleCaptchaSiteDisabledV1, identity.LifecycleAggregateCaptchaSiteV1
	site.SiteDisabled.BeforeVersion, site.AggregateVersion = 1, 2
	site.EpochPublished.BeforeVersion = 1
	if _, err := identity.NewLifecycleEnvelopeV1(site); err == nil {
		t.Fatal("site disable admitted epoch arm")
	}
	site.EpochPublished.BeforeVersion = 0
	if _, err := identity.NewLifecycleEnvelopeV1(site); err != nil {
		t.Fatal("unchanged valid site arm rejected", err)
	}
}

func TestRiskEpochLifecyclePreservesOriginalCreationWire(t *testing.T) {
	s := canonicalLifecycleFixture(t)
	s.EventID = "BQUFBQUFBQUFBQUFBQUFBQ"
	s.CommandID, s.CorrelationID = "BAQEBAQEBAQEBAQEBAQEBA", "BAQEBAQEBAQEBAQEBAQEBA"
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := e.MarshalBinary()
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(wire)) != "9ed27620181ba2c1353eb9fbd73ac600db17d7ba0417617737203d88c7b1c2da" {
		t.Fatal("creation wire changed from exact pre-extension source", err)
	}
}

func TestLifecycleMinorPayloadRejectsKnownForeignMarkers(t *testing.T) {
	creation := canonicalLifecycleFixture(t)
	site := canonicalLifecycleFixture(t)
	site.Schema, site.AggregateKind = identity.LifecycleCaptchaSiteDisabledV1, identity.LifecycleAggregateCaptchaSiteV1
	site.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	site.SiteDisabled.BeforeVersion, site.AggregateVersion = 1, 2
	risk := canonicalRiskEpochFixture(t)
	for _, test := range []struct {
		name    string
		spec    identity.LifecycleEnvelopeSpecV1
		payload string
		mixed   string
	}{
		{"risk-disabled", risk, "\xa2\x69published\xf5\x6ebefore_version\x00", "\xa3\x68disabled\xf5\x69published\xf5\x6ebefore_version\x00"},
		{"risk-disabled-false", risk, "\xa2\x69published\xf5\x6ebefore_version\x00", "\xa3\x68disabled\xf4\x69published\xf5\x6ebefore_version\x00"},
		{"risk-status", risk, "\xa2\x69published\xf5\x6ebefore_version\x00", "\xa3\x66status\x66active\x69published\xf5\x6ebefore_version\x00"},
		{"site-published", site, "\xa2\x68disabled\xf5\x6ebefore_version\x01", "\xa3\x68disabled\xf5\x69published\xf5\x6ebefore_version\x01"},
		{"site-published-false", site, "\xa2\x68disabled\xf5\x6ebefore_version\x01", "\xa3\x68disabled\xf5\x69published\xf4\x6ebefore_version\x01"},
		{"site-status", site, "\xa2\x68disabled\xf5\x6ebefore_version\x01", "\xa3\x66status\x66active\x68disabled\xf5\x6ebefore_version\x01"},
		{"creation-disabled", creation, "\xa1\x66status\x66active", "\xa2\x66status\x66active\x68disabled\xf5"},
		{"creation-published", creation, "\xa1\x66status\x66active", "\xa2\x66status\x66active\x69published\xf5"},
		{"creation-before-version", creation, "\xa1\x66status\x66active", "\xa2\x66status\x66active\x6ebefore_version\x00"},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.spec.SchemaMinor = 1
			envelope, err := identity.NewLifecycleEnvelopeV1(test.spec)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := envelope.MarshalBinary()
			if err != nil || bytes.Count(wire, []byte(test.payload)) != 1 {
				t.Fatal("original canonical payload missing", err)
			}
			mixed := bytes.Replace(wire, []byte(test.payload), []byte(test.mixed), 1)
			parsed, err := identity.ParseLifecycleEnvelopeV1(mixed)
			if !errors.Is(err, identity.ErrInvalidLifecycleEnvelope) || parsed.Valid() {
				t.Fatal("known foreign payload marker was accepted as an additive minor field", err)
			}
		})
	}
}

func TestLifecycleMinorPayloadRetainsGenuinelyUnknownFields(t *testing.T) {
	creation := canonicalLifecycleFixture(t)
	site := canonicalLifecycleFixture(t)
	site.Schema, site.AggregateKind = identity.LifecycleCaptchaSiteDisabledV1, identity.LifecycleAggregateCaptchaSiteV1
	site.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	site.SiteDisabled.BeforeVersion, site.AggregateVersion = 1, 2
	for _, test := range []struct {
		name    string
		spec    identity.LifecycleEnvelopeSpecV1
		payload string
	}{
		{"creation", creation, "\xa1\x66status\x66active"},
		{"site", site, "\xa2\x68disabled\xf5\x6ebefore_version\x01"},
		{"risk", canonicalRiskEpochFixture(t), "\xa2\x69published\xf5\x6ebefore_version\x00"},
	} {
		t.Run(test.name, func(t *testing.T) {
			test.spec.SchemaMinor = 1
			envelope, err := identity.NewLifecycleEnvelopeV1(test.spec)
			if err != nil {
				t.Fatal(err)
			}
			wire, err := envelope.MarshalBinary()
			if err != nil || bytes.Count(wire, []byte(test.payload)) != 1 {
				t.Fatal("original canonical payload missing", err)
			}
			futurePayload := append([]byte{test.payload[0] + 1, 0x61, 'x', 0x01}, test.payload[1:]...)
			future := bytes.Replace(wire, []byte(test.payload), futurePayload, 1)
			parsed, err := identity.ParseLifecycleEnvelopeV1(future)
			if err != nil || parsed.Record() != test.spec {
				t.Fatal("genuinely unknown payload field changed the known arm", err)
			}
			retained, err := parsed.MarshalBinary()
			if err != nil || !bytes.Equal(retained, future) {
				t.Fatal("accepted future payload bytes were not retained", err)
			}
		})
	}
}
