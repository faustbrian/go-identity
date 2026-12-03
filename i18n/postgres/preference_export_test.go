package postgres

import (
	"context"
	"testing"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestPreferenceExportCutRegistrationDoesNotGrantWork(t *testing.T) {
	first := NewPreferenceExportCutContributor()
	second := NewPreferenceExportCutContributor()
	if first == second {
		t.Fatal("separate contributor instances share scope identity")
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{first})
	if err != nil {
		t.Fatal(err)
	}
	descriptors := registry.Descriptors()
	if len(descriptors) != 1 || descriptors[0] != (kernel.ContributorDescriptor{Owner: "identity/i18n", ContractID: "identity/i18n/privacy-cut-v1", Version: 1}) {
		t.Fatal("incorrect semantic export ownership")
	}
	if _, err := kernel.NewContributorRegistry([]kernel.Contributor{&PreferenceExportCutContributor{}}); err == nil {
		t.Fatal("zero-value contributor registered")
	}
	if position, err := first.CapturePrivacyExportCut(context.Background(), kernel.PrivacyExportCutWork{}); err == nil || position != 0 {
		t.Fatal("registration alone granted export capture")
	}
}
