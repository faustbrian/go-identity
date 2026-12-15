package postgres

import (
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestPrivacyPolicyEmptyContributorOwnsOnlyV1ExcludedProjections(t *testing.T) {
	excluded := []string{"audit", "authorization", "identity/apikey", "identity/delivery", "identity/otp", "identity/password", "identity/risk", "scim"}
	for _, owner := range append(identity.PrivacyExportContributorsV1(), "", " audit", "audit/postgres", "identity/risk/valkey") {
		t.Run(owner, func(t *testing.T) {
			p, err := NewPrivacyExportPolicyEmptyContributor(owner)
			if !slices.Contains(excluded, owner) {
				if err == nil || p.Descriptor() != (ContributorDescriptor{}) {
					t.Fatal("an absent, unknown or portable owner acquired an empty-projection descriptor", err)
				}
				return
			}
			if err != nil || p.Descriptor() != (ContributorDescriptor{Owner: owner, ContractID: owner + "/privacy-cut-v1", Version: 1}) {
				t.Fatal("closed policy owner did not receive its exact staged descriptor", err)
			}
			if position, err := p.CapturePrivacyExportCut(t.Context(), PrivacyExportCutWork{}); err == nil || position != 0 {
				t.Fatal("unbound Work fabricated an authoritative cut", err)
			}
			if fragment, err := p.CapturePrivacyExportFragment(t.Context(), PrivacyExportFragmentWork{}); err == nil || fragment != (PrivacyExportFragmentCapture{}) {
				t.Fatal("unbound Work fabricated an omitted fragment", err)
			}
		})
	}
}
