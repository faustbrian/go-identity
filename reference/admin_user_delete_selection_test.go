package reference

import (
	"crypto/sha256"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestAdminUserDeleteSelectionRequiresItsDependencies(t *testing.T) {
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, owner := range identity.DeletionConsumers() {
		contracts[owner] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte(owner))}
	}
	valid := func() StoreConfiguration {
		return StoreConfiguration{UserAnonymization: &UserAnonymizationConfiguration{}, AdminAuthorization: &AdminAuthorizationConfiguration{
			UserDelete: &AdminUserDeleteConfiguration{ConsumerContracts: contracts, RetentionPolicyVersion: 1, Reasons: []identity.PolicyReason{"abuse"}, Organizations: OrganizationsShared},
			HTTP:       &HTTPAdminAuthorizationConfiguration{UserDelete: true},
		}}
	}
	if err := validateAdminUserDeleteSelection(valid()); err != nil {
		t.Fatal(err)
	}
	// Shared organizations may sit beside a composed organization owner, and
	// absent ones need no owner.
	beside := valid()
	beside.Organization = &OrganizationConfiguration{}
	absent := valid()
	absent.AdminAuthorization.UserDelete.Organizations = OrganizationsAbsent
	for name, c := range map[string]StoreConfiguration{"shared beside owner": beside, "absent without owner": absent} {
		if err := validateAdminUserDeleteSelection(c); err != nil {
			t.Fatal(name, err)
		}
	}
	short := map[string]kernel.StatusConsumerContract{}
	for owner, contract := range contracts {
		short[owner] = contract
	}
	delete(short, "audit")
	for name, mutate := range map[string]func(*StoreConfiguration){
		"no anonymization":    func(c *StoreConfiguration) { c.UserAnonymization = nil },
		"route without owner": func(c *StoreConfiguration) { c.AdminAuthorization.UserDelete = nil },
		"no retention":        func(c *StoreConfiguration) { c.AdminAuthorization.UserDelete.RetentionPolicyVersion = 0 },
		"no reasons":          func(c *StoreConfiguration) { c.AdminAuthorization.UserDelete.Reasons = nil },
		"short manifest":      func(c *StoreConfiguration) { c.AdminAuthorization.UserDelete.ConsumerContracts = short },
	} {
		c := valid()
		mutate(&c)
		if err := validateAdminUserDeleteSelection(c); err == nil {
			t.Fatal("admin user deletion selected without", name)
		}
	}
}

func TestAdminUserDeleteOrganizationPorts(t *testing.T) {
	if _, ok := ownershipPort(OrganizationsAbsent).(noOrganizations); !ok {
		t.Fatal("absent organizations did not select the no-organizations port")
	}
	if _, ok := ownershipPort(OrganizationsShared).(organizationOwnership); !ok {
		t.Fatal("shared organizations did not select the reading port")
	}
	if sole, err := (noOrganizations{}).SoleOrganizationOwner(t.Context(), kernel.Work{}, "tenant-a", "user-a"); sole || err != nil {
		t.Fatal("no-organizations port", sole, err)
	}
}
