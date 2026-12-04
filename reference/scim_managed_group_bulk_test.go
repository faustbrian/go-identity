package reference

import (
	"testing"

	scim "github.com/faustbrian/go-scim"
	scimpg "github.com/faustbrian/go-scim/postgres"
)

func TestManagedSCIMGroupBulkUsesOneCompatibleOwner(t *testing.T) {
	const members = 8
	policy := scimpg.ManagedGroupBulkPolicy{MaximumMembers: members, Request: scim.DefaultBulkPolicy(), Response: scim.DefaultBulkResponsePolicy()}
	owner := &ManagedSCIMConnectionConfiguration{}
	selected := StoreConfiguration{
		HTTPManagedSCIMGroupsRead: &HTTPManagedSCIMGroupsReadConfiguration{
			Native: owner, RateNamespace: "managed-scim", RateKey: [32]byte{1}, EnableGet: true, MaximumMembers: members,
		},
		HTTPManagedSCIMGroupBulk:             &HTTPManagedSCIMGroupBulkConfiguration{Policy: policy},
		HTTPManagedSCIMServiceProviderConfig: true,
	}
	profile, _, err := managedSCIMUsersOptions(selected)
	if err != nil || profile == nil || profile.Native != owner || profile.RateNamespace != "managed-scim" {
		t.Fatal("Group Bulk and discovery did not adopt the selected managed owner and rate namespace", err)
	}
	wrongLimit := selected
	limits := *wrongLimit.HTTPManagedSCIMGroupBulk
	limits.Policy.MaximumMembers++
	wrongLimit.HTTPManagedSCIMGroupBulk = &limits
	if _, _, err := managedSCIMUsersOptions(wrongLimit); err == nil {
		t.Fatal("Group Bulk accepted a different Group member ceiling")
	}
	competingRoute := selected
	competingRoute.HTTPManagedSCIMServiceProviderConfig = false
	competingRoute.SCIMBulk = &SCIMBulkConfiguration{}
	if _, _, err := managedSCIMUsersOptions(competingRoute); err == nil {
		t.Fatal("managed and preprovisioned Bulk selected the same HTTP route")
	}
}
