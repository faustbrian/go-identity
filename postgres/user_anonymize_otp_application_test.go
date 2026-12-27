package postgres

import (
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeOTPApplicationAcceptsOnlyOriginalOTPEvidence(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	admission := UserAnonymizeConsumerAdmission{EventID: strings.Repeat("a", 64), EventSchemaVersion: 1}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "identity/otp", ContractVersion: 3,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: 1,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).UnixMicro(),
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x5E})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
		want   bool
	}{
		{name: "erased material", want: true},
		{name: "proved absence of any OTP state", want: true, change: func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementNotApplicable
		}},
		{name: "a later checkpoint revision", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.CheckpointVersion, s.MutationVersion = 2, 2 }},
		{name: "pending evidence", change: func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status = identity.LifecycleAcknowledgementPending
			s.LimitationCode = identity.LifecycleLimitationDependencyUnavailable
		}},
		{name: "another owner", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "identity/email" }},
		{name: "another event", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.EventID = strings.Repeat("b", 64) }},
		{name: "other generation", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.Generation++ }},
		{name: "other contract", change: func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			example := spec
			if tc.change != nil {
				tc.change(&example)
			}
			ack, err := identity.SealLifecycleAcknowledgementV1(example, key)
			if err != nil {
				t.Fatal("seal the native test observation", err)
			}
			if got := validUserAnonymizeOTPApplicationAcknowledgement(ack, scope, admission, 3); got != tc.want {
				t.Fatalf("eligible for owner application = %v, want %v", got, tc.want)
			}
		})
	}
	if s, err := NewUserAnonymizeOTPApplication(nil, UserAnonymizeOTPApplicationConfig{}); s != nil || err == nil {
		t.Fatal("OTP application composed without a completion source")
	}
}

// A nil or unscoped OTP application refuses before any I/O, with no
// owner record and no acknowledgement.
func TestUserAnonymizeOTPApplicationRefusesUnscopedCalls(t *testing.T) {
	scope := UserAnonymizeCascadeScope{TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
	var invalid identity.InvalidInputError
	var absent *UserAnonymizeOTPApplication
	if got, err := absent.Apply(t.Context(), scope); got != (AppliedUserAnonymizeOTP{}) || !errors.As(err, &invalid) {
		t.Fatal("nil OTP application applied", err)
	}
	if got, err := absent.Status(t.Context(), scope); got != (AppliedUserAnonymizeOTP{}) || !errors.As(err, &invalid) {
		t.Fatal("nil OTP application reported status", err)
	}
	unwired := &UserAnonymizeOTPApplication{}
	for _, bad := range []UserAnonymizeCascadeScope{{}, {TenantID: "tenant", UserID: "user", CascadeID: "AgICAgICAgICAgICAgICAg"}, {TenantID: "tenant", UserID: "user", CascadeID: "bad", Generation: 1}} {
		if got, err := unwired.Apply(t.Context(), bad); got != (AppliedUserAnonymizeOTP{}) || !errors.As(err, &invalid) {
			t.Fatal("OTP application applied an invalid scope", bad, err)
		}
		if got, err := unwired.Status(t.Context(), bad); got != (AppliedUserAnonymizeOTP{}) || !errors.As(err, &invalid) {
			t.Fatal("OTP application read an invalid scope", bad, err)
		}
	}
}
