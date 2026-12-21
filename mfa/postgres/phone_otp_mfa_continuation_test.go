package mfapostgres

import (
	"context"
	"testing"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func phoneOTPContinuationFixture(t testing.TB) (mfa.PartialAuthContinuation, kernel.OTPReservationBinding, kernel.MFAContinuationPlan) {
	t.Helper()
	s, _ := continuationFixture(t).Bindings()
	b := kernel.OTPReservationBinding{Command: identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: s.TenantID, AnonymousFlowID: string(s.SourcePreAuthID), OperationID: "identity.phone.signin", SchemaID: "identity.phone.signin.native-v1", SchemaVersion: 1, PolicyVersion: s.PolicyVersion}, Plan: kernel.OTPAttemptPlan{Mode: kernel.OTPConsume, AttemptFingerprint: [32]byte{3}}}
	s.PrimaryProofID = auth.ProofID(b.Command.CommandID)
	s.PrimaryProofDigest = b.Plan.AttemptFingerprint
	s.AllowedMethods = []string{"totp"}
	c, err := mfa.NewPartialAuthContinuation(s)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := c.ScopeDigest()
	p := kernel.MFAContinuationPlan{ID: identity.CommandID(s.ID), UserID: identity.UserID(s.SubjectID), ScopeDigest: digest, PolicyVersion: s.PolicyVersion, FactorVersion: s.FactorVersion, IssuedAt: s.IssuedAt, ExpiresAt: s.ExpiresAt}
	return c, b, p
}

func TestPhoneOTPContinuationRequiresExactCheckedOriginal(t *testing.T) {
	c, b, p := phoneOTPContinuationFixture(t)
	if !phoneOTPContinuationMatches(c, b, p) {
		t.Fatal("original consuming phone-OTP scope denied")
	}
	for name, change := range map[string]func(*kernel.OTPReservationBinding){
		"foreign command": func(v *kernel.OTPReservationBinding) { v.Command.CommandID = "AgICAgICAgICAgICAgICAg" },
		"foreign tenant":  func(v *kernel.OTPReservationBinding) { v.Command.TenantID = "other" },
		"foreign browser": func(v *kernel.OTPReservationBinding) { v.Command.AnonymousFlowID = "AgICAgICAgICAgICAgICAg" },
		"authenticated":   func(v *kernel.OTPReservationBinding) { v.Command.UserID = "user" },
		"ordinary OTP":    func(v *kernel.OTPReservationBinding) { v.Command.OperationID = "identity.otp.consume" },
		"foreign schema":  func(v *kernel.OTPReservationBinding) { v.Command.SchemaID = "other" },
		"foreign version": func(v *kernel.OTPReservationBinding) { v.Command.SchemaVersion++ },
		"record":          func(v *kernel.OTPReservationBinding) { v.Command.RecordID = "other" },
		"stale policy":    func(v *kernel.OTPReservationBinding) { v.Command.PolicyVersion++ },
		"check only":      func(v *kernel.OTPReservationBinding) { v.Plan.Mode = kernel.OTPCheck },
		"other attempt":   func(v *kernel.OTPReservationBinding) { v.Plan.AttemptFingerprint[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			bad := b
			change(&bad)
			if phoneOTPContinuationMatches(c, bad, p) {
				t.Fatal("unrelated consuming submission adopted original continuation")
			}
		})
	}
	for name, change := range map[string]func(*kernel.MFAContinuationPlan){
		"child":   func(v *kernel.MFAContinuationPlan) { v.ID = b.Command.CommandID },
		"subject": func(v *kernel.MFAContinuationPlan) { v.UserID = "other" },
		"scope":   func(v *kernel.MFAContinuationPlan) { v.ScopeDigest[0] ^= 1 },
		"policy":  func(v *kernel.MFAContinuationPlan) { v.PolicyVersion++ },
		"factor":  func(v *kernel.MFAContinuationPlan) { v.FactorVersion++ },
		"time":    func(v *kernel.MFAContinuationPlan) { v.IssuedAt = v.IssuedAt.Add(1) },
		"expiry":  func(v *kernel.MFAContinuationPlan) { v.ExpiresAt = v.ExpiresAt.Add(1) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := p
			change(&bad)
			if phoneOTPContinuationMatches(c, b, bad) {
				t.Fatal("substituted frozen child adopted original continuation")
			}
		})
	}
	for _, methods := range [][]string{{"recovery-code"}, {"totp", "recovery-code"}} {
		s, _ := c.Bindings()
		s.AllowedMethods = methods
		other, err := mfa.NewPartialAuthContinuation(s)
		if err != nil {
			t.Fatal(err)
		}
		plan := p
		plan.ScopeDigest, _ = other.ScopeDigest()
		if phoneOTPContinuationMatches(other, b, plan) {
			t.Fatal("unselected second-factor method admitted")
		}
	}
	for _, ctx := range []context.Context{nil, t.Context()} {
		if err := PersistPhoneOTPContinuation(ctx, kernel.Work{}, nil, identity.Command{}, c); err == nil {
			t.Fatal("unowned Work persisted phone-OTP continuation")
		}
	}
}
