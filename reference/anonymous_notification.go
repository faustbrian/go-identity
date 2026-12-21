package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
)

var _ anonymous.UpgradeRecoverySource = (*AnonymousService)(nil)

// NotifyUpgrade explicitly observes a committed upgrade through its real native
// original-command recovery owner. It retains graph initialization, exact tenant,
// cancellation and shutdown custody through the entire callback. The callback
// runs outside identity transactions and locks and must honor its context.
//
// The hook must durably apply once per (record.TenantID, record.CommandID) in its
// application-effect transaction. A callback failure leaves the upgrade committed;
// retry notification with original possession, never the successful Upgrade. No
// hook runs implicitly in Upgrade or RecoverUpgrade. Nil hooks and unselected
// upgrades deny. This returns no bearer, CSRF, proof or replacement session.
func (f *AnonymousService) NotifyUpgrade(ctx context.Context, r anonymous.UpgradeRecoveryRequest, hook anonymous.UpgradeHook) (anonymous.UpgradeNotificationResult, error) {
	w, done, a, err := f.enter(ctx, r.Recovery.TenantID)
	if err != nil {
		return anonymous.UpgradeNotificationResult{}, err
	}
	defer done()
	if a.upgrade == nil {
		return anonymous.UpgradeNotificationResult{}, identity.UnavailableError{}
	}
	notifier, err := anonymous.NewUpgradeNotifier(a.upgrade, hook, a.repository.MaximumDuration)
	if err != nil {
		return anonymous.UpgradeNotificationResult{}, err
	}
	return notifier.NotifyUpgrade(w, r)
}
