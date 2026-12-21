package anonymous_test

import (
	"context"
	"time"

	"github.com/faustbrian/go-identity/anonymous"
)

func ExampleUpgradeNotifier_NotifyUpgrade() {
	// Supply the actual native UpgradeService (or selected Reference handle),
	// not a recovery source that trusts caller-provided mappings. Save both
	// original recovery queries and possessions before leaving the upgrade flow.
	notify := func(ctx context.Context, owner anonymous.UpgradeRecoverySource, original anonymous.UpgradeRecoveryRequest, applyOnce anonymous.UpgradeHook) (anonymous.UpgradeNotificationResult, error) {
		notifier, err := anonymous.NewUpgradeNotifier(owner, applyOnce, 2*time.Second)
		if err != nil {
			return anonymous.UpgradeNotificationResult{}, err
		}
		return notifier.NotifyUpgrade(ctx, original)
	}
	// applyOnce atomically records (record.TenantID, record.CommandID) with its
	// application effect. It must acknowledge that same key on a later retry.
	// If notification fails, retry notify, never the successful upgrade. Its
	// result distinguishes the durable upgrade outcome from hook acknowledgement.
	_ = notify
}
