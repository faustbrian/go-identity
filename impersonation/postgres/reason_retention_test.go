package impersonationpostgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/impersonation"
)

func TestImpersonationReasonRetentionRequiresExplicitOwnerAndBounds(t *testing.T) {
	for _, owner := range []*Service{nil, {}, {config: Config{}}} {
		page, err := owner.EraseExpiredReasons(context.Background(), "tenant-a", "", 1)
		if !errors.Is(err, impersonation.ErrInvalidInput) || page != (ReasonErasurePage{}) {
			t.Fatal("unconfigured owner admitted erasure", err, page)
		}
	}
}

func TestImpersonationReasonRetentionPolicyRequiresDeclaredBoundedPeriod(t *testing.T) {
	for _, policy := range []struct {
		period   time.Duration
		revision uint64
		valid    bool
	}{
		{0, 0, true}, {time.Hour, 1, true}, {time.Microsecond, 1, true},
		{0, 1, false}, {time.Hour, 0, false}, {-time.Hour, 1, false},
		{time.Nanosecond, 1, false}, {101 * 365 * 24 * time.Hour, 1, true},
	} {
		if got := validReasonRetentionConfig(Config{ReasonRetentionPeriod: policy.period, ReasonRetentionPolicyVersion: policy.revision}); got != policy.valid {
			t.Fatal("retention period/revision validity mismatch", policy.period, policy.revision, got)
		}
	}
}

func TestImpersonationReasonRetentionMigrationPreservesOriginalHistory(t *testing.T) {
	ctx := context.Background()
	legacy, err := (DirectStartMigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history, err := (ReasonRetentionMigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 13 {
		t.Fatal("retention did not append exactly v13")
	}
	for i, predecessor := range legacy {
		if history[i].Version() != predecessor.Version() || history[i].Checksum() != predecessor.Checksum() {
			t.Fatal("retention changed installed predecessor history", i)
		}
	}
	if history[12].Version() != 13 || history[12].DownSQL() != "" {
		t.Fatal("retention must be forward-only")
	}
	if _, err := (ReasonRetentionMigrationSource{}).Load(nil); err == nil {
		t.Fatal("retention accepted nil context")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := (ReasonRetentionMigrationSource{}).Load(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("retention hid cancellation", err)
	}
}
