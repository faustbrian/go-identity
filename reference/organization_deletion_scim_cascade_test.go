package reference

import (
	"reflect"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	scimpg "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// The SCIM cascade composes only with every owner it drives: the scim
// consumer reconciled, SSO's directory source storage, the finalization's
// native owner, SSO producer keys equal to the keys the cascade verifies,
// and a bounded pass.
func TestOrganizationDeletionSCIMCascadeRefusesAnIncompleteSelection(t *testing.T) {
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(42, [32]byte{0x42})
	if err != nil {
		t.Fatal(err)
	}
	other, err := identity.NewLifecycleAcknowledgementEvidenceKey(42, [32]byte{0x24})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[uint32]identity.LifecycleAcknowledgementEvidenceKey{42: key}
	valid := func() (StoreConfiguration, *organizationState, *scimConnectionDeletionFinalizationState) {
		c := StoreConfiguration{DirectorySync: new(DirectorySyncConfiguration),
			SCIMConnectionDeletionFinalization: &SCIMConnectionDeletionFinalizationConfiguration{SSOKeys: keys, MaterialDisposition: &serverNoCallPolicy{marker: 1}}}
		org := &organizationState{deletion: &organizationDeletionState{reconciled: []string{scimpg.OrganizationDeletionSCIMConsumerID},
			keys: OrganizationDeletionClosureConfiguration{ActorID: "reconciler", SCIMCascade: &OrganizationDeletionSCIMCascadeConfiguration{
				Authorization: &serverNoCallPolicy{marker: 2}, BatchLimit: 10, PolicyID: "reference-deletion", PolicyVersion: 1,
				Coordinator:         kernel.CoordinatorConfig{QueryPolicy: &kernel.CommandQueryPolicy{PolicyVersion: 1}, AdmissionPolicy: &kernel.CommandQueryPolicy{PolicyVersion: 1}},
				SSOAcknowledgements: ssopg.DirectorySyncSCIMDeletionAcknowledgementConfig{CurrentKeyVersion: 42, Keys: keys}}}}}
		return c, org, &scimConnectionDeletionFinalizationState{}
	}
	for name, change := range map[string]func(*StoreConfiguration, *organizationState, **scimConnectionDeletionFinalizationState){
		"scim not reconciled": func(_ *StoreConfiguration, o *organizationState, _ **scimConnectionDeletionFinalizationState) {
			o.deletion.reconciled = nil
		},
		"no directory sync": func(c *StoreConfiguration, _ *organizationState, _ **scimConnectionDeletionFinalizationState) {
			c.DirectorySync = nil
		},
		"no finalization owner": func(_ *StoreConfiguration, _ *organizationState, f **scimConnectionDeletionFinalizationState) {
			*f = nil
		},
		"no finalization configuration": func(c *StoreConfiguration, _ *organizationState, _ **scimConnectionDeletionFinalizationState) {
			c.SCIMConnectionDeletionFinalization = nil
		},
		"no authorization": func(_ *StoreConfiguration, o *organizationState, _ **scimConnectionDeletionFinalizationState) {
			o.deletion.keys.SCIMCascade.Authorization = nil
		},
		"empty pass": func(_ *StoreConfiguration, o *organizationState, _ **scimConnectionDeletionFinalizationState) {
			o.deletion.keys.SCIMCascade.BatchLimit = 0
		},
		"oversized pass": func(_ *StoreConfiguration, o *organizationState, _ **scimConnectionDeletionFinalizationState) {
			o.deletion.keys.SCIMCascade.BatchLimit = 101
		},
		"other producer keys": func(_ *StoreConfiguration, o *organizationState, _ **scimConnectionDeletionFinalizationState) {
			o.deletion.keys.SCIMCascade.SSOAcknowledgements.Keys = map[uint32]identity.LifecycleAcknowledgementEvidenceKey{42: other}
		},
		"no native owner": func(*StoreConfiguration, *organizationState, **scimConnectionDeletionFinalizationState) {},
		"no coordinator": func(_ *StoreConfiguration, o *organizationState, _ **scimConnectionDeletionFinalizationState) {
			o.deletion.keys.SCIMCascade.Coordinator = kernel.CoordinatorConfig{}
		},
		"no policy": func(_ *StoreConfiguration, o *organizationState, _ **scimConnectionDeletionFinalizationState) {
			o.deletion.keys.SCIMCascade.PolicyID, o.deletion.keys.SCIMCascade.PolicyVersion = "", 0
		},
	} {
		c, org, finalization := valid()
		change(&c, org, &finalization)
		err := composeOrganizationDeletionSCIMCascade(c, ReferenceDependencies{}, org, finalization)
		if invalid, ok := err.(identity.InvalidInputError); !ok || invalid.Field != "reference_organization_deletion_scim_cascade" || org.deletion.scimCascade != nil {
			t.Fatal(name, "composed or failed differently", err)
		}
	}
	c, org, finalization := valid()
	org.deletion.keys.SCIMCascade = nil
	if err := composeOrganizationDeletionSCIMCascade(c, ReferenceDependencies{}, org, finalization); err != nil || org.deletion.scimCascade != nil {
		t.Fatal("an unselected cascade was composed or refused", err)
	}
}

func TestOrganizationDeletionSCIMAcknowledgementHistoryIsSSOsRetirementThenAbsentSource(t *testing.T) {
	history, err := organizationDeletionSCIMAcknowledgementMigrationHistory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if history.namespace != organizationDeletionSCIMAcknowledgementHistory || len(history.history) != 2 || len(history.guards) != 2 {
		t.Fatal("the history is not the two SSO steps", history.namespace, len(history.history))
	}
	// The guards name exactly the objects each step creates, so a database
	// holding any of them outside this history is refused, never adopted.
	want := []migrationGuard{
		{version: 1, schema: "sso_providers", tables: []string{"directory_sync_source_retirements"}, functions: []string{"require_directory_sync_source_not_retired"}},
		{version: 2, schema: "sso_providers", tables: []string{"directory_sync_absent_source_acknowledgements"},
			functions: []string{"directory_source_lock_key", "require_directory_source_not_absent"}},
	}
	if !reflect.DeepEqual(history.guards, want) {
		t.Fatal("the history's guards do not name exactly its objects", history.guards)
	}
	for i, step := range history.history {
		if uint64(step.Version()) != uint64(i+1) || history.owners[step.Version()] != "sso/postgres" {
			t.Fatal("step", i, "is not owned by sso/postgres at its version")
		}
	}
}
