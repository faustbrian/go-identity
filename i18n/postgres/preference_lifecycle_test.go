package postgres

import (
	"context"
	"github.com/faustbrian/go-identity/i18n"
	"testing"
)

func TestPreferenceLifecycleErasureRejectsChangedAdmissionAndCut(t *testing.T) {
	c := i18n.PreferenceLifecycleCommand{CommandID: "AgICAgICAgICAgICAgICAg", ManifestVersion: "identity-lifecycle-consumers-v1", PrivacyEpoch: 2, ExpectedVersion: 3}
	if validatePreferenceLifecycleAdmission(&c, c.CommandID, c.ManifestVersion, c.PrivacyEpoch) != nil || validatePreferenceLifecycleCut(&c, 3) != nil {
		t.Fatal("exact native original binding rejected")
	}
	if validatePreferenceLifecycleAdmission(&c, "AwMDAwMDAwMDAwMDAwMDAw", c.ManifestVersion, 2) == nil {
		t.Fatal("different original command accepted")
	}
	if validatePreferenceLifecycleAdmission(&c, c.CommandID, "another-manifest", 2) == nil {
		t.Fatal("different native manifest accepted")
	}
	if validatePreferenceLifecycleAdmission(&c, c.CommandID, c.ManifestVersion, 3) == nil {
		t.Fatal("different native epoch accepted")
	}
	for _, prior := range []uint64{0, 2, 4} {
		if validatePreferenceLifecycleCut(&c, prior) == nil {
			t.Fatal("changed or invented absent preference cut accepted")
		}
	}
	c.ExpectedVersion = 0
	if validatePreferenceLifecycleCut(&c, 0) != nil || validatePreferenceLifecycleCut(&c, 1) == nil {
		t.Fatal("proved absence changed original version binding")
	}
}

func TestPreferenceLifecycleDispatchRequiresNativeAuthority(t *testing.T) {
	var _ i18n.PreferenceLifecycleContributor = (*UserAnonymizePreferenceContributor)(nil)
	var _ i18n.PreferenceLifecycleContributor = (*DeletionPreferenceContributor)(nil)
	var _ i18n.PreferenceLifecycleContributor = (*preferenceExportLifecycleInvocation)(nil)
	command := i18n.PreferenceLifecycleCommand{Operation: i18n.PreferenceLifecycleDelete, Key: i18n.PreferenceKey{TenantID: "tenant", SubjectID: "subject"}, CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, CommandID: "AgICAgICAgICAgICAgICAg", ManifestVersion: "identity-lifecycle-consumers-v1", PrivacyEpoch: 2, ExpectedVersion: 3, Limit: 1}
	for _, owner := range []i18n.PreferenceLifecycleContributor{&DeletionPreferenceContributor{}, &UserAnonymizePreferenceContributor{}, &preferenceExportLifecycleInvocation{}} {
		result, err := owner.ContributePreferenceLifecycle(context.Background(), command)
		if err == nil || result.Acknowledgement.Valid() || result.Fragment.ContentLength != 0 {
			t.Fatal("structural command or zero owner granted lifecycle authority")
		}
	}
}
