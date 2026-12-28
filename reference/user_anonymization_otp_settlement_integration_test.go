//go:build integration

package reference_test

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	otppg "github.com/faustbrian/go-identity/otp/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
)

const referenceOTPCompletionKeyVersion = 44

// configureReferenceOTPCompletion selects the identity/otp completion on the
// graph's composed OTP store.
func configureReferenceOTPCompletion(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.OTP == nil || c.UserAnonymization == nil {
		t.Fatal("the OTP completion needs the composed OTP store and user anonymization")
	}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(referenceOTPCompletionKeyVersion, [32]byte{0x44})
	if err != nil {
		t.Fatal(err)
	}
	c.UserAnonymization.OTPCompletion = &reference.UserAnonymizationOTPCompletionConfig{
		CurrentKeyVersion: referenceOTPCompletionKeyVersion,
		RetainedKeys:      map[uint32]identity.LifecycleAcknowledgementEvidenceKey{referenceOTPCompletionKeyVersion: key},
	}
}

// proveReferenceOTPOwnerApplication completes identity/otp for the cascade
// and has its owner apply that exact acknowledgement, so the settlement
// sweep counts a real owner application rather than a fixture row.
func proveReferenceOTPOwnerApplication(t *testing.T, ctx context.Context, features reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	worker, err := features.UserAnonymizationOTPCompletion()
	if err != nil {
		t.Fatal("otp worker is not composed with user anonymization", err)
	}
	if got, err := worker.ApplicationStatus(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeOTPApplicationAbsent) || got != (kernel.AppliedUserAnonymizeOTP{}) {
		t.Fatal("an otp owner application was recorded before the acknowledgement", err)
	}
	if _, err := worker.ApplyToOwner(ctx, scope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
		t.Fatal("the otp owner applied, or refused for another reason, before its consumer completed", err)
	}
	completed, err := worker.Complete(ctx, scope)
	if err != nil || completed.State != otppg.OTPAnonymizationApplied {
		t.Fatal("the otp consumer did not complete", completed.State, err)
	}
	record := completed.Acknowledgement.Record()
	if record.EvidenceKeyVersion != referenceOTPCompletionKeyVersion {
		t.Fatal("the otp acknowledgement used another evidence key", record.EvidenceKeyVersion)
	}
	applied, err := worker.ApplyToOwner(ctx, scope)
	if err != nil || applied.AcknowledgementDigest != record.Digest || applied.EvidenceKeyVersion != record.EvidenceKeyVersion || applied.AppliedAt.IsZero() {
		t.Fatal("the owner did not apply the exact otp acknowledgement", err)
	}
	if again, err := worker.ApplyToOwner(ctx, scope); err != nil || again != applied {
		t.Fatal("a repeated otp owner application was not idempotent", err)
	}
	if status, err := worker.ApplicationStatus(ctx, scope); err != nil || status != applied {
		t.Fatal("otp application status did not return the original owner application", err)
	}
}
