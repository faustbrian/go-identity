package reference_test

import (
	"context"

	"github.com/faustbrian/go-identity/anonymous"
	"github.com/faustbrian/go-identity/reference"
)

func ExampleAnonymousService_NotifyUpgrade() {
	// Retain the successful upgrade's original two recovery queries, both
	// original credentials/CSRF synchronizers and exact trusted ingress.
	notify := func(ctx context.Context, features reference.FeatureSet, original anonymous.UpgradeRecoveryRequest, applyOnce anonymous.UpgradeHook) (anonymous.UpgradeNotificationResult, error) {
		owner, err := features.Anonymous()
		if err != nil {
			return anonymous.UpgradeNotificationResult{}, err
		}
		return owner.NotifyUpgrade(ctx, original, applyOnce)
	}
	// applyOnce commits (record.TenantID, record.CommandID) with its application
	// effect. If it already applied, acknowledge that exact same key. On hook
	// failure, retry notify, not Upgrade: the result still reports Committed.
	_ = notify
}
