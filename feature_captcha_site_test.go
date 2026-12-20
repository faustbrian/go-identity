package identity_test

import (
	"bytes"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

func TestCaptchaSiteDisableHasExactRecordSubjectAndCanonicalLifecycle(t *testing.T) {
	op := identity.CaptchaSiteDisableOperation()
	if err := op.Validate(); err != nil {
		t.Fatal(err)
	}
	b := recordSubjectFeatureSpec().Binding
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	b.RecordID = "BAQEBAQEBAQEBAQEBAQEBA"
	if _, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Operation: op, Binding: b}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []authorization.SubjectKind{authorization.SubjectUser, authorization.SubjectAPIKey} {
		bad := b
		bad.ActorKind = kind
		if bad.ValidateFor(op) == nil {
			t.Fatal("site owner accepted a substituted actor namespace")
		}
	}
	s := canonicalLifecycleFixture(t)
	s.Schema, s.AggregateKind, s.AggregateVersion = identity.LifecycleCaptchaSiteDisabledV1, identity.LifecycleAggregateCaptchaSiteV1, 2
	s.Payload = identity.LifecycleIdentityCreatedPayloadV1{}
	s.SiteDisabled = identity.LifecycleCaptchaSiteDisabledPayloadV1{BeforeVersion: 1}
	e, err := identity.NewLifecycleEnvelopeV1(s)
	if err != nil {
		t.Fatal("actual site-disabled union arm missing", err)
	}
	wire, _ := e.MarshalBinary()
	parsed, err := identity.ParseLifecycleEnvelopeV1(wire)
	if err != nil || parsed.Record() != s {
		t.Fatal("site-disabled canonical roundtrip", err)
	}
	falseMeaning := bytes.Replace(wire, []byte{0xf5}, []byte{0xf4}, 1)
	if _, err := identity.ParseLifecycleEnvelopeV1(falseMeaning); err == nil {
		t.Fatal("site-disabled schema accepted false disabled state")
	}
	for _, mutate := range []func(*identity.LifecycleEnvelopeSpecV1){
		func(s *identity.LifecycleEnvelopeSpecV1) { s.AggregateVersion = 1 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.SiteDisabled.BeforeVersion = 0 },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Payload.Status = identity.StatusActive },
		func(s *identity.LifecycleEnvelopeSpecV1) { s.Schema = identity.LifecycleIdentityCreatedV1 },
	} {
		bad := s
		mutate(&bad)
		if _, err := identity.NewLifecycleEnvelopeV1(bad); err == nil {
			t.Fatal("mixed or noncausal lifecycle arm accepted")
		}
	}
}
