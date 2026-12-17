package mfapostgres

import (
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAdminMFARecoveryIssuePreparationApprovalKeepsOriginalExclusiveCutoff(t *testing.T) {
	original := recoveryIssueApprovalOriginalFixture(t)
	for _, now := range []time.Time{original.capturedAt, original.validUntil.Add(-time.Microsecond)} {
		if err := adminMFARecoveryIssuePreparationApprovalTime(original, now); err != nil {
			t.Fatal("exact original interval denied", err)
		}
	}
	for _, now := range []time.Time{
		{}, original.capturedAt.Add(-time.Microsecond), original.validUntil,
		original.validUntil.Add(time.Microsecond), original.capturedAt.Add(time.Nanosecond),
	} {
		if err := adminMFARecoveryIssuePreparationApprovalTime(original, now); err == nil {
			t.Fatal("early gate admitted expired, future or lossy database time")
		}
	}
	if !original.validUntil.Equal(original.capturedAt.Add(time.Minute)) {
		t.Fatal("checking preparation renewed the original cutoff")
	}
	original.validUntil = original.capturedAt
	if err := adminMFARecoveryIssuePreparationApprovalTime(original, original.capturedAt); err == nil {
		t.Fatal("invalid original interval admitted")
	}
}

func TestAdminMFARecoveryIssuePreparationApprovalRejectsMissingNativeWork(t *testing.T) {
	original := recoveryIssueApprovalOriginalFixture(t)
	if err := RequireAdminMFARecoveryIssuePreparationApproval(t.Context(), kernel.Work{}, nil, identity.Command{}, original.reference, original.intent); err == nil {
		t.Fatal("missing preparation Work admitted original approval")
	}
	//glippy:ignore nil-context -- this test proves a nil context cannot fabricate approval admission.
	if err := RequireAdminMFARecoveryIssuePreparationApproval(nil, kernel.Work{}, nil, identity.Command{}, mfa.AdminMFARecoveryIssueApprovalReference{}, mfa.AdminMFARecoveryIssueIntent{}); err == nil {
		t.Fatal("nil scope fabricated approval admission")
	}
}
