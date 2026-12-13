package postgres

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

type otpAttemptIdentifierFence interface {
	RequireVerifiedIdentifier(context.Context, OTPAttemptContributor, VerifiedIdentifierAdmission) error
}

type otpReservationIdentifierFence interface {
	RequireVerifiedIdentifier(context.Context, OTPReservationContributor, VerifiedIdentifierAdmission) error
}

func otpVerifiedIdentifierFixture(t *testing.T, ctx context.Context, phase, ownerMode string) (Work, func(context.Context, VerifiedIdentifierAdmission) error, func()) {
	t.Helper()
	w, _, _ := otpAuthorityFixture(t, ctx, "attempt", "")
	r := w.state.execution.reservation
	command := codeCodecCommand(t, featureCodecSpec(), "123456")
	w.state.feature = r.plan.feature
	w.state.featureAttempted = true
	owner := otpReservationOwner(r.plan)
	selected := owner
	if ownerMode == "foreign" {
		selected = &otpExecutionProbe{}
	}
	if ownerMode == "nil-owner" {
		selected = nil
	}
	reservation := otpReservationState{coordinator: r.coordinator, work: w, plan: r.plan, command: command, owner: owner, active: true}
	var fence otpReservationIdentifierFence
	var deactivate func()
	switch phase {
	case "attempt":
		h := OTPAttemptWork{state: &otpAttemptState{work: w, command: command, owner: owner, active: true}}
		f, ok := any(h).(otpAttemptIdentifierFence)
		if !ok {
			t.Fatal("native OTP attempt has no original verified-identifier fence")
		}
		return w, func(ctx context.Context, e VerifiedIdentifierAdmission) error {
			return f.RequireVerifiedIdentifier(ctx, selected, e)
		}, func() { h.state.active = false }
	case "reservation":
		h := OTPReservationWork{state: &reservation}
		fence, _ = any(h).(otpReservationIdentifierFence)
		deactivate = func() { h.state.active = false }
	case "apply":
		h := OTPApplyWork{state: &otpExecutionState{reservation: reservation, phase: otpCheck}}
		fence, _ = any(h).(otpReservationIdentifierFence)
		deactivate = func() { h.state.phase = otpFinalize }
	default:
		t.Fatal("unknown native OTP phase")
	}
	if fence == nil {
		t.Fatal("native OTP phase has no original verified-identifier fence")
	}
	return w, func(ctx context.Context, e VerifiedIdentifierAdmission) error {
		return fence.RequireVerifiedIdentifier(ctx, selected, e)
	}, deactivate
}

func originalOTPIdentifier() VerifiedIdentifierAdmission {
	return VerifiedIdentifierAdmission{IdentifierID: "original-email", Kind: identity.IdentifierEmail,
		IdentifierVersion: 3, VerificationVersion: 5,
		User: UserAuthorityAdmission{UserAuthorityVersion: 13, IdentifierAuthorityVersion: 17, CredentialAuthorityVersion: 19}}
}

func TestOTPVerifiedIdentifierInvocationFailures(t *testing.T) {
	for _, phase := range []string{"attempt", "reservation", "apply"} {
		for _, mode := range []string{"foreign", "nil-owner", "nil-context", "canceled", "returned", "open-cursor", "malformed", "non-channel-kind"} {
			t.Run(phase+"/"+mode, func(t *testing.T) {
				ctx := context.Background()
				w, check, deactivate := otpVerifiedIdentifierFixture(t, ctx, phase, mode)
				expected := originalOTPIdentifier()
				switch mode {
				case "nil-context":
					ctx = nil
				case "canceled":
					canceled, cancel := context.WithCancel(ctx)
					cancel()
					ctx = canceled
				case "returned":
					deactivate()
				case "open-cursor":
					w.state.rows = &WorkRows{}
				case "malformed":
					expected.IdentifierVersion = 0
				case "non-channel-kind":
					expected.Kind = identity.IdentifierUsername
				}
				err := check(ctx, expected)
				w.state.rows = nil
				if err == nil || w.state.sqlStarted {
					t.Fatal("invalid native OTP identifier admission reached SQL")
				}
				if mode == "returned" {
					if w.state.failed != nil || w.usable() != nil {
						t.Fatal("returned OTP handle poisoned a subsequent phase")
					}
				} else if w.state.failed == nil || w.usable() == nil {
					t.Fatal("ignored live identifier denial left original Work usable")
				}
				if mode == "canceled" && !errors.Is(err, context.Canceled) {
					t.Fatalf("cancellation classification: %v", err)
				}
			})
		}
	}
}

func TestOTPVerifiedIdentifierZeroHandles(t *testing.T) {
	attempt, ok := any(OTPAttemptWork{}).(otpAttemptIdentifierFence)
	if !ok || attempt.RequireVerifiedIdentifier(context.Background(), nil, originalOTPIdentifier()) == nil {
		t.Fatal("zero OTP attempt did not deny identifier admission")
	}
	for _, handle := range []any{OTPReservationWork{}, OTPApplyWork{}} {
		fence, ok := handle.(otpReservationIdentifierFence)
		if !ok || fence.RequireVerifiedIdentifier(context.Background(), nil, originalOTPIdentifier()) == nil {
			t.Fatal("zero OTP phase did not deny identifier admission")
		}
	}
}
