package mfapostgres

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	webauthn "github.com/faustbrian/go-webauthn"
)

// Original opaque input comes from the real root service. This deliberate
// constructor-boundary fixture returns denial before generation or persistence;
// it authenticates neither a session nor a credential and reveals no challenge.
type securityKeyEnrollmentCapture struct {
	webauthn.Store
	creation webauthn.CeremonyCreation
}

func (s *securityKeyEnrollmentCapture) CreateCeremony(_ context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	s.creation = input
	return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeNotCommitted, webauthn.Denied{}
}

func securityKeyEnrollmentInput(t *testing.T, resident, assertion bool) webauthn.CeremonyCreation {
	t.Helper()
	capture := &securityKeyEnrollmentCapture{}
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	protocol, err := webauthn.New(webauthn.Config{TenantID: "tenant-a", RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Security key", Origins: []string{"https://login.example.com"}, Version: 3}, ChallengeKey: key, MaximumDuration: time.Second}, webauthn.Dependencies{Store: capture})
	if err != nil {
		t.Fatal(err)
	}
	scope := webauthn.CeremonyContext{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "security-key-enrollment"}
	if assertion {
		_, _ = protocol.BeginAssertion(t.Context(), webauthn.BeginAssertionRequest{Context: scope, Origin: "https://login.example.com", UserHandle: bytes.Repeat([]byte{3}, 32), AllowedCredentials: [][]byte{[]byte("existing-passkey")}})
	} else {
		_, _ = protocol.BeginRegistration(t.Context(), webauthn.BeginRegistrationRequest{Context: scope, Origin: "https://login.example.com", UserHandle: bytes.Repeat([]byte{3}, 32), ResidentKeyRequired: resident})
	}
	if _, err := capture.creation.Intent(); err != nil {
		t.Fatal("root did not create an original protocol input", err)
	}
	return capture.creation
}

func securityKeyEnrollmentPreparation() SecurityKeyEnrollmentPreparation {
	return SecurityKeyEnrollmentPreparation{FactorID: "AgICAgICAgICAgICAgICAg", AuthorityVersion: 7, CreatedAt: time.Date(2026, 12, 21, 12, 0, 0, 123456000, time.UTC), TTL: 10 * time.Minute}
}

func TestSecurityKeyPendingEnrollmentRetainsOriginalProtocolAndFactorScope(t *testing.T) {
	input := securityKeyEnrollmentInput(t, false, false)
	preparation := securityKeyEnrollmentPreparation()
	pending, err := NewPreparedSecurityKeyEnrollment(input, preparation)
	if err != nil {
		t.Fatal("genuine root creation did not prepare pending factor metadata", err)
	}
	metadata, err := pending.Metadata()
	if err != nil || metadata.TenantID != "tenant-a" || metadata.UserID != "user-a" || metadata.FactorID != preparation.FactorID || metadata.AuthorityVersion != 7 || metadata.CreationCommandID != "AQEBAQEBAQEBAQEBAQEBAQ" || metadata.RPID != "example.com" || metadata.RPVersion != 3 || !bytes.Equal(metadata.UserHandle, bytes.Repeat([]byte{3}, 32)) || !metadata.CreatedAt.Equal(preparation.CreatedAt) || !metadata.ExpiresAt.Equal(preparation.CreatedAt.Add(preparation.TTL)) {
		t.Fatal("pending enrollment replaced original tenant/user/RP/handle/epoch/lifetime", err)
	}
	metadata.UserHandle[0] = 9
	fields, err := pending.Fields()
	if err != nil {
		t.Fatal(err)
	}
	for i := range fields {
		if fields[i].Value.Kind == identity.FeatureBytes {
			fields[i].Value.Bytes[0] = 9
		}
	}
	again, err := pending.Metadata()
	if err != nil || !bytes.Equal(again.UserHandle, bytes.Repeat([]byte{3}, 32)) {
		t.Fatal("caller projection changed original pending protocol metadata", err)
	}
	fields, err = pending.Fields()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	created, expires := false, false
	for _, field := range fields {
		if field.Name == "factor.method" && field.Value.Kind == identity.FeatureText && field.Value.Text == "security-key" {
			found = true
		}
		if field.Name == "factor.enrollment-created-at" && field.Value.Kind == identity.FeatureTime && field.Value.Time.Equal(preparation.CreatedAt) {
			created = true
		}
		if field.Name == "factor.enrollment-expires-at" && field.Value.Kind == identity.FeatureTime && field.Value.Time.Equal(preparation.CreatedAt.Add(preparation.TTL)) {
			expires = true
		}
	}
	if !found || !created || !expires || fmt.Sprintf("%#v", pending) != "mfapostgres.PreparedSecurityKeyEnrollment(redacted)" {
		t.Fatal("pending security-key shape or diagnostic boundary lost")
	}
	if _, err := json.Marshal(pending); err == nil {
		t.Fatal("pending protocol/factor custody serialized")
	}
}

func TestSecurityKeyPendingEnrollmentRejectsPasskeyAssertionsAndUnboundScope(t *testing.T) {
	for _, input := range []webauthn.CeremonyCreation{{}, securityKeyEnrollmentInput(t, true, false), securityKeyEnrollmentInput(t, false, true)} {
		if _, err := NewPreparedSecurityKeyEnrollment(input, securityKeyEnrollmentPreparation()); err == nil {
			t.Fatal("zero, primary-passkey or assertion input became pending second-factor enrollment")
		}
	}
	input := securityKeyEnrollmentInput(t, false, false)
	for _, change := range []func(*SecurityKeyEnrollmentPreparation){
		func(p *SecurityKeyEnrollmentPreparation) { p.FactorID = "invalid" },
		func(p *SecurityKeyEnrollmentPreparation) { p.FactorID = "AQEBAQEBAQEBAQEBAQEBAQ" },
		func(p *SecurityKeyEnrollmentPreparation) { p.AuthorityVersion = 0 },
		func(p *SecurityKeyEnrollmentPreparation) { p.AuthorityVersion = math.MaxUint64 },
		func(p *SecurityKeyEnrollmentPreparation) { p.CreatedAt = time.Time{} },
		func(p *SecurityKeyEnrollmentPreparation) { p.CreatedAt = p.CreatedAt.Add(time.Nanosecond) },
		func(p *SecurityKeyEnrollmentPreparation) { p.TTL = 0 },
		func(p *SecurityKeyEnrollmentPreparation) { p.TTL = time.Second - time.Nanosecond },
		func(p *SecurityKeyEnrollmentPreparation) { p.TTL = 15*time.Minute + time.Microsecond },
	} {
		preparation := securityKeyEnrollmentPreparation()
		change(&preparation)
		if _, err := NewPreparedSecurityKeyEnrollment(input, preparation); err == nil {
			t.Fatal("invalid or renewable pending factor scope accepted")
		}
	}
	if _, err := (PreparedSecurityKeyEnrollment{}).Metadata(); err == nil {
		t.Fatal("zero pending metadata admitted")
	}
	if _, err := (PreparedSecurityKeyEnrollment{}).Fields(); err == nil {
		t.Fatal("zero pending intent admitted")
	}
}

// A pending span that is not positive would wrap in the unsigned TTL field;
// Fields refuses it rather than recording a huge enrollment lifetime.
func TestSecurityKeyPendingFieldsRefuseNonPositiveSpan(t *testing.T) {
	at := time.Unix(1800000000, 0).UTC()
	for _, expires := range []time.Time{at, at.Add(-time.Second)} {
		p := PreparedSecurityKeyEnrollment{state: &securityKeyPendingEnrollment{metadata: PendingSecurityKeyMetadata{CreatedAt: at, ExpiresAt: expires}}}
		if fields, err := p.Fields(); err == nil || fields != nil {
			t.Fatal("non-positive pending span produced fields", expires.Sub(at))
		}
	}
}
