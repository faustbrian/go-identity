package mfapostgres

import (
	"testing"
	"time"
)

func TestAdminMFAResetFactorWorkDoesNotExtendApprovalWhileLocking(t *testing.T) {
	original := resetApprovalOriginalFixture(t)
	tests := []struct {
		at   time.Time
		want bool
	}{
		{original.capturedAt.Add(-time.Microsecond), false},
		{original.capturedAt, true},
		{original.validUntil.Add(-time.Microsecond), true},
		{original.validUntil, false},
		{original.validUntil.Add(time.Microsecond), false},
	}
	for _, tt := range tests {
		if adminMFAResetFactorApprovalValidAt(tt.at, original) != tt.want {
			t.Fatalf("incorrect original eligibility at %s", tt.at)
		}
	}
}
