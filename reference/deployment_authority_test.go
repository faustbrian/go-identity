package reference

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestDeploymentAuthoritySelectionRequiresExactReferenceDeployment(t *testing.T) {
	c := StoreConfiguration{}
	if err := validateGlobalAuthorityAdvanceSelection(c); err != nil {
		t.Fatal("an unselected base graph must remain valid", err)
	}
	c.GlobalAuthorityAdvance = &kernel.GlobalAuthorityAdvanceServiceConfig{GlobalAuthorityID: "deployment-a", ControlPlaneTenantID: "platform"}
	if err := validateGlobalAuthorityAdvanceSelection(c); err == nil {
		t.Fatal("a selected writer cannot rely on undeclared authority history")
	}
	c.OTP = &OTPSendConfiguration{BootstrapTenantIDs: []identity.TenantID{"tenant-a"}}
	c.OTP.Store.GlobalAuthorityID = "deployment-b"
	if err := validateGlobalAuthorityAdvanceSelection(c); err == nil {
		t.Fatal("a different deployment cannot select the graph's writer")
	}
	c.OTP.Store.GlobalAuthorityID = "deployment-a"
	if err := validateGlobalAuthorityAdvanceSelection(c); err != nil {
		t.Fatal("exact native selection was rejected", err)
	}
	c.GlobalAuthorityAdvance.ControlPlaneTenantID = "tenant-a"
	if err := validateGlobalAuthorityAdvanceSelection(c); err == nil {
		t.Fatal("ordinary tenant accepted as the operator's journal partition")
	}
}

func TestDeploymentAuthorityOffAndRetainedHistory(t *testing.T) {
	ctx := context.Background()
	state := &storeState{features: &featureState{composed: true}}
	stores := StoreSet{state: state}
	f := FeatureSet{state: state}
	if got, err := f.GlobalAuthorityAdvance(); err == nil || got != nil {
		t.Fatal("unselected graph exposed a deployment operator handle")
	}
	base := []migrationHistory{{namespace: ""}}
	got, err := stores.globalAuthorityAdvanceMigrationCatalog(ctx, base)
	if err != nil || len(got) != 1 || got[0].namespace != "" {
		t.Fatal("unselected graph added authority schema", err)
	}
	state.features.retainGlobalAuthorityAdvanceHistory = true
	got, err = stores.globalAuthorityAdvanceMigrationCatalog(ctx, base)
	if err != nil || len(got) != 2 || got[0].namespace != "" || got[1].namespace != "identity_global_authority" || len(got[1].history) != 1 {
		t.Fatal("retained history did not append the single native owner step", err)
	}
	step := got[1].history[0]
	if got[1].owners[step.Version()] != "identity/postgres" || step.Name() != "identity_global_authority_cascade" {
		t.Fatal("Reference changed the selected store's migration authority")
	}
	if got, err := f.GlobalAuthorityAdvance(); err == nil || got != nil {
		t.Fatal("retaining existing schema enabled deployment writes")
	}
}
