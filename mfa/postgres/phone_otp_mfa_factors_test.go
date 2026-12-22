package mfapostgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPhoneOTPMFAFactorObservationRequiresOriginalConfirmedTOTP(t *testing.T) {
	b := identity.CommandBinding{TenantID: "tenant"}
	scope := kernel.MFAContinuationPlan{UserID: "recipient", FactorVersion: 7}
	observed := phoneOTPMFAFactorObservation{tenant: "tenant", user: "recipient", version: 7, enrolled: true, totp: "AQEBAQEBAQEBAQEBAQEBAQ"}
	if err := requirePhoneOTPMFAFactorObservation(b, scope, observed); err != nil {
		t.Fatal("selected original confirmed TOTP rejected", err)
	}
	for name, change := range map[string]func(*phoneOTPMFAFactorObservation){
		"foreign tenant":             func(o *phoneOTPMFAFactorObservation) { o.tenant = "other" },
		"foreign user":               func(o *phoneOTPMFAFactorObservation) { o.user = "other" },
		"stale factor generation":    func(o *phoneOTPMFAFactorObservation) { o.version++ },
		"unknown factor generation":  func(o *phoneOTPMFAFactorObservation) { o.version = 0 },
		"known empty":                func(o *phoneOTPMFAFactorObservation) { o.enrolled = false },
		"no confirmed TOTP":          func(o *phoneOTPMFAFactorObservation) { o.totp = "" },
		"malformed confirmed factor": func(o *phoneOTPMFAFactorObservation) { o.totp = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := observed
			change(&bad)
			if err := requirePhoneOTPMFAFactorObservation(b, scope, bad); err == nil {
				t.Fatal("foreign/stale/unconfirmed factor admitted")
			}
		})
	}
}

func TestPhoneOTPMFAFactorFencesRejectUnownedPhases(t *testing.T) {
	ctx := t.Context()
	for name, check := range map[string]func(context.Context) error{
		"attempt": func(ctx context.Context) error {
			return RequirePhoneOTPMFAAttemptFactors(ctx, kernel.OTPAttemptWork{}, nil, "recipient", 7)
		},
		"reservation": func(ctx context.Context) error {
			return RequirePhoneOTPMFAReservationFactors(ctx, kernel.OTPReservationWork{}, nil, "recipient", 7)
		},
		"apply": func(ctx context.Context) error {
			return RequirePhoneOTPMFAApplyFactors(ctx, kernel.OTPApplyWork{}, nil, "recipient", 7)
		},
		"finalize": func(ctx context.Context) error {
			return RequirePhoneOTPMFAFinalizeFactors(ctx, kernel.OTPFinalizeWork{}, nil, "recipient", 7)
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := check(ctx); err == nil {
				t.Fatal("zero/foreign phase read factor authority")
			}
			//glippy:ignore nil-context -- this test proves a nil context is rejected.
			if err := check(nil); err == nil {
				t.Fatal("nil context read factor authority")
			}
			canceled, cancel := context.WithCancel(ctx)
			cancel()
			if err := check(canceled); err == nil {
				t.Fatal("canceled phase read factor authority")
			}
		})
	}
}

func TestPhoneOTPMFAFactorReaderRequiresOwnedBoundedPrimary(t *testing.T) {
	for _, ctx := range []context.Context{nil, t.Context()} {
		if state, err := ReadPhoneOTPMFASigninFactors(ctx, nil, "tenant", "recipient", time.Second); err == nil || state.Version() != 0 {
			t.Fatal("missing owned primary fabricated a factor snapshot")
		}
	}
}
