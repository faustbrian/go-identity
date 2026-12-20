package reference

import (
	"context"
	"github.com/faustbrian/go-identity/i18n"
	"testing"
)

func TestPreferenceLifecycleWorkerRequiresSelectedLiveGraph(t *testing.T) {
	c := i18n.PreferenceLifecycleCommand{Operation: i18n.PreferenceLifecycleAnonymize, Key: i18n.PreferenceKey{TenantID: "tenant", SubjectID: "subject"}, CommandID: "AgICAgICAgICAgICAgICAg", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", ManifestVersion: "identity-lifecycle-consumers-v1", Generation: 1, PrivacyEpoch: 2, ExpectedVersion: 3, Limit: 1}
	for _, worker := range []*UserAnonymizationLocalePreferenceWorker{nil, {}} {
		if result, err := worker.ContributePreferenceLifecycle(context.Background(), c); err == nil || result.Acknowledgement.Valid() {
			t.Fatal("unselected graph dispatched lifecycle work")
		}
	}
	c.Operation = i18n.PreferenceLifecycleDelete
	if result, err := (&UserAnonymizationLocalePreferenceWorker{}).ContributePreferenceLifecycle(context.Background(), c); err == nil || result.Acknowledgement.Valid() {
		t.Fatal("anonymization worker admitted deletion")
	}
}
