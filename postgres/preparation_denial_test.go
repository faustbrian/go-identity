package postgres

import (
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

type denialOptIn struct {
	FeaturePreparationContributor
	selected bool
}

func (d denialOptIn) JournalsDeniedPreparation(identity.FeatureOperation) bool { return d.selected }

func TestDeniableRefusalIsKernelAllowlisted(t *testing.T) {
	command := func(op identity.FeatureOperation) identity.Command {
		t.Helper()
		b, _, _ := otpSendCaptchaPreparationFixture(t, op.RecordRequirement == identity.FeatureRecordOmitted)
		b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
		if op.RecordRequirement == identity.FeatureRecordOmitted {
			b.RecordID = ""
		} else if b.RecordID == "" {
			b.RecordID = "AwMDAwMDAwMDAwMDAwMDAw"
		}
		if op.SubjectRequirement == identity.FeatureSubjectUser {
			b.UserID, b.AnonymousFlowID = "user", ""
		}
		return featureCodecCommand(t, identity.FeatureCommandSpec{Binding: b, Operation: op})
	}
	for _, op := range otpSendRequestOperations {
		c := command(op)
		denied, ok := deniableRefusal(denialOptIn{selected: true}, c, PreparationDeniedError{})
		if !ok || denied.Throttled() {
			t.Fatal("allowlisted opted-in denial not journaled", op.SchemaID)
		}
		throttle, ok := deniableRefusal(denialOptIn{selected: true}, c, PreparationDeniedError{RetryAfter: 1500 * time.Millisecond})
		if !ok || throttle.RetryAfter != 2*time.Second {
			t.Fatal("throttle wait not rounded up to whole seconds", op.SchemaID, throttle.RetryAfter)
		}
		for _, err := range []error{identity.ForbiddenError{}, PreparationRefusedError{}, errors.New("outage"), PreparationDeniedError{RetryAfter: time.Millisecond}, PreparationDeniedError{RetryAfter: time.Hour + time.Second}, PreparationDeniedError{RetryAfter: -time.Second}} {
			if _, ok := deniableRefusal(denialOptIn{selected: true}, c, err); ok {
				t.Fatal("a non-denial or out-of-bounds wait was journaled", op.SchemaID, err)
			}
		}
		if _, ok := deniableRefusal(denialOptIn{selected: false}, c, PreparationDeniedError{}); ok {
			t.Fatal("denial journaled without the owner's opt-in", op.SchemaID)
		}
		if _, ok := deniableRefusal(releaseOptIn{selected: true}, c, PreparationDeniedError{}); ok {
			t.Fatal("the release opt-in journaled a denial", op.SchemaID)
		}
	}
	for _, magic := range []bool{false, true} {
		mb, _, _ := magicLinkRequestCaptchaFixture(t, false, false)
		op := MagicLinkRequestCaptchaOperation()
		if !magic {
			op.SchemaID = "magic-link-request"
		}
		mb.SchemaID = op.SchemaID
		c := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: mb, Operation: op})
		if _, ok := deniableRefusal(denialOptIn{selected: true}, c, PreparationDeniedError{}); !ok {
			t.Fatal("magic-link request denial not journaled", op.SchemaID)
		}
	}
	for _, op := range []identity.FeatureOperation{anonymousCreationOperation(), otpMFALoginSendOperation, identity.OTPPasswordResetRequestOperation()} {
		if deniableOperation(op) || featureFailureCodeAllowed(op, FeatureFailurePreparationDenied) || featureFailureCodeAllowed(op, FeatureFailurePreparationThrottled) {
			t.Fatal("a non-allowlisted operation may journal a pre-start denial", op.SchemaID)
		}
	}
	var forbidden identity.ForbiddenError
	if !errors.As(error(PreparationDeniedError{RetryAfter: time.Second}), &forbidden) {
		t.Fatal("denial is not a definite ForbiddenError")
	}
}

func TestPreparationDenialErrorNamesRemainingWait(t *testing.T) {
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		code    FeatureFailureCode
		retryAt time.Time
		want    time.Duration
	}{
		"denied":           {FeatureFailurePreparationDenied, time.Time{}, 0},
		"remaining":        {FeatureFailurePreparationThrottled, now.Add(90*time.Second + time.Millisecond), 91 * time.Second},
		"elapsed floors":   {FeatureFailurePreparationThrottled, now.Add(-time.Minute), time.Second},
		"capped at a hour": {FeatureFailurePreparationThrottled, now.Add(2 * time.Hour), time.Hour},
	} {
		var denied PreparationDeniedError
		if err := preparationDenialError(tc.code, tc.retryAt, now); !errors.As(err, &denied) || denied.RetryAfter != tc.want {
			t.Fatal(name, err)
		}
	}
	var unavailable identity.UnavailableError
	if !errors.As(featureFailureError(FeatureFailurePreparationDenied), &unavailable) || !errors.As(featureFailureError(FeatureFailurePreparationThrottled), &unavailable) {
		t.Fatal("a pre-start refusal surfaced outside its preparation journal")
	}
}

func TestJournalResultRetryAtOnlyWithThrottle(t *testing.T) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		code    FeatureFailureCode
		retryAt time.Time
	}{
		"throttle without instant": {FeatureFailurePreparationThrottled, time.Time{}},
		"denial with instant":      {FeatureFailurePreparationDenied, at},
		"other code with instant":  {FeatureFailureOTPSendLimited, at},
		"inexact instant":          {FeatureFailurePreparationThrottled, at.Add(time.Nanosecond)},
		"non-UTC instant":          {FeatureFailurePreparationThrottled, at.In(time.FixedZone("x", 3600))},
	} {
		if _, err := encodeJournalResultRetry(claimRequest{}, identity.CommandResult{}, tc.code, "denied", tc.retryAt); err == nil {
			t.Fatal(name)
		}
	}
}

func TestPreparationDenialCodesAreValid(t *testing.T) {
	if !FeatureFailurePreparationDenied.valid() || !FeatureFailurePreparationThrottled.valid() || (FeatureFailurePreparationThrottled + 1).valid() {
		t.Fatal("pre-start refusal codes outside the valid range")
	}
	for _, op := range otpSendRequestOperations {
		if !otpIssuanceOperation(op) {
			t.Fatal("a journaled send refusal operation is not an OTP send", op.SchemaID)
		}
	}
}
