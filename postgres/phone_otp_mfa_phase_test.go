package postgres

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type phoneOTPMFAPhaseSelector interface {
	PhoneOTPMFAChallenge(PhoneOTPMFAChallengeContributor, identity.UserID, uint64) (MFAContinuationPlan, error)
}

func phoneOTPMFAPhaseFixture(t *testing.T, phase string) (Work, any, *phoneOTPMFAValidationParticipant, func()) {
	t.Helper()
	c, _, _ := coordinatorFixture(t)
	b, p := phoneOTPMFAPlanFixture(t)
	command := phoneOTPMFACommand(t, b, p)
	owner := &phoneOTPMFAValidationParticipant{expected: command, challenge: *p.MFAContinuation}
	owner.operations = []identity.FeatureOperation{p.Feature.Operation}
	registry, err := NewContributorRegistry([]Contributor{&Repository{}, &riskPassiveProbe{registryContributor{p.Contributors[1]}}, &riskPassiveProbe{registryContributor{p.Contributors[2]}}, owner, &issuancePlanProbe{}})
	if err != nil {
		t.Fatal(err)
	}
	c.registry, p.Contributors = registry, registry.Descriptors()
	seed, err := securityMutationAudit(t.Context(), b, 0, 0, time.Now().UTC().Truncate(time.Microsecond), "committed", p.Audits[0].EventType, p.SubjectType, b.AnonymousFlowID, "protected", true)
	if err != nil {
		t.Fatal(err)
	}
	p.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(b, p.Feature.Operation, p.SubjectType, seed)
	if err != nil {
		t.Fatal(err)
	}
	_, _, frozen, err := c.prepareOTPReservation(b, command, p)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	w := Work{state: &workState{ctx: ctx, cancel: cancel, binding: b, generation: 1, registry: registry.state}}
	w.state.execution = &domainExecution{coordinator: c, reservation: &reservationState{coordinator: c, plan: frozen, journal: journalReservation{generation: 1}}}
	r := otpReservationState{coordinator: c, work: w, plan: frozen, command: command, owner: owner, active: true}
	switch phase {
	case "attempt":
		h := OTPAttemptWork{state: &otpAttemptState{work: w, owner: owner, command: command, active: true}}
		return w, h, owner, func() { h.state.active = false }
	case "reservation":
		h := OTPReservationWork{state: &r}
		return w, h, owner, func() { h.state.active = false }
	case "apply":
		h := OTPApplyWork{state: &otpExecutionState{reservation: r, phase: otpCheck}}
		return w, h, owner, func() { h.state.phase = otpFinalize }
	case "finalize":
		h := OTPFinalizeWork{state: &otpExecutionState{reservation: r, phase: otpFinalize}}
		return w, h, owner, func() { h.state.phase = otpRelease }
	}
	t.Fatal("unknown OTP phase")
	return Work{}, nil, nil, nil
}

func TestPhoneOTPMFAPhaseBorrowsOnlyOriginalSelectedUserAndGeneration(t *testing.T) {
	for _, phase := range []string{"attempt", "reservation", "apply", "finalize"} {
		t.Run(phase, func(t *testing.T) {
			w, handle, owner, closeHandle := phoneOTPMFAPhaseFixture(t, phase)
			read, ok := handle.(phoneOTPMFAPhaseSelector)
			if !ok {
				t.Fatal("OTP phase cannot borrow its frozen selected MFA user/version")
			}
			original := owner.challenge
			got, err := read.PhoneOTPMFAChallenge(owner, original.UserID, original.FactorVersion)
			if err != nil || got != original {
				t.Fatal("original selected MFA scope lost", err)
			}
			got.UserID = "replacement"
			got.FactorVersion++
			again, err := read.PhoneOTPMFAChallenge(owner, original.UserID, original.FactorVersion)
			if err != nil || again != original {
				t.Fatal("returned projection changed frozen user/version")
			}
			for _, bad := range []struct {
				user    identity.UserID
				version uint64
			}{{"other", original.FactorVersion}, {original.UserID, original.FactorVersion + 1}, {original.UserID, 0}} {
				if scope, err := read.PhoneOTPMFAChallenge(owner, bad.user, bad.version); err == nil || scope != (MFAContinuationPlan{}) {
					t.Fatal("substituted native user/version admitted")
				}
			}
			if scope, err := read.PhoneOTPMFAChallenge(&phoneOTPMFAValidationParticipant{}, original.UserID, original.FactorVersion); err == nil || scope != (MFAContinuationPlan{}) {
				t.Fatal("foreign owner borrowed selected scope")
			}
			frozen := w.state.execution.reservation.plan
			frozen.mfaContinuation = nil
			if scope, err := read.PhoneOTPMFAChallenge(owner, original.UserID, original.FactorVersion); err == nil || scope != (MFAContinuationPlan{}) {
				t.Fatal("ordinary phone OTP became selected MFA")
			}
			frozen.mfaContinuation = cloneMFAContinuationPlan(&original)
			issued := frozen.issuance
			frozen.issuance = nil
			if scope, err := read.PhoneOTPMFAChallenge(owner, original.UserID, original.FactorVersion); err == nil || scope != (MFAContinuationPlan{}) {
				t.Fatal("phone MFA without its required child borrowed scope")
			}
			frozen.issuance = issued
			closeHandle()
			if scope, err := read.PhoneOTPMFAChallenge(owner, original.UserID, original.FactorVersion); err == nil || scope != (MFAContinuationPlan{}) {
				t.Fatal("returned/wrong-phase handle borrowed scope")
			}
		})
	}
}

func TestPhoneOTPMFAPhaseZeroAndCanceledHandlesDeny(t *testing.T) {
	for _, handle := range []phoneOTPMFAPhaseSelector{OTPAttemptWork{}, OTPReservationWork{}, OTPApplyWork{}, OTPFinalizeWork{}} {
		if scope, err := handle.PhoneOTPMFAChallenge(nil, "user", 1); err == nil || scope != (MFAContinuationPlan{}) {
			t.Fatal("zero phase borrowed phone MFA scope")
		}
	}
	for _, phase := range []string{"attempt", "reservation", "apply", "finalize"} {
		t.Run(phase, func(t *testing.T) {
			w, handle, owner, _ := phoneOTPMFAPhaseFixture(t, phase)
			w.state.cancel()
			read := handle.(phoneOTPMFAPhaseSelector)
			if scope, err := read.PhoneOTPMFAChallenge(owner, owner.challenge.UserID, owner.challenge.FactorVersion); err == nil || scope != (MFAContinuationPlan{}) {
				t.Fatal("canceled phase borrowed phone MFA scope")
			}
		})
	}
}
