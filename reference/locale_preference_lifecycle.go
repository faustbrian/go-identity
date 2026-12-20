package reference

import (
	"context"

	"github.com/faustbrian/go-identity/i18n"
)

var _ i18n.PreferenceLifecycleContributor = (*UserAnonymizationLocalePreferenceWorker)(nil)

// ContributePreferenceLifecycle selects only the existing configured locale
// anonymization worker after graph startup. The native owner authenticates the
// original command/cascade/epoch and preference cut; this adapter grants no new
// operation, storage, lifecycle application or account-closure authority.
func (w *UserAnonymizationLocalePreferenceWorker) ContributePreferenceLifecycle(ctx context.Context, c i18n.PreferenceLifecycleCommand) (i18n.PreferenceLifecycleResult, error) {
	if c.Operation != i18n.PreferenceLifecycleAnonymize || c.Validate() != nil {
		return i18n.PreferenceLifecycleResult{}, i18n.PreferenceInputError{}
	}
	call, done, native, err := w.enter(ctx, c.Key.TenantID)
	if err != nil {
		return i18n.PreferenceLifecycleResult{}, err
	}
	defer done()
	return native.ContributePreferenceLifecycle(call, c)
}
