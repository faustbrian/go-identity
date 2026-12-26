package reference

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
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

// The One Tap global consumer is composed exactly when the global advance and
// One Tap compose together: its acknowledgement-shape steps follow 1500 in the
// advance's ledger and readiness guards the final constraint. One Tap alone or
// the advance alone adds none of them, and the worker needs both.
func TestOneTapGlobalConsumerComposesOnlyWithTheAdvance(t *testing.T) {
	ctx := context.Background()
	base := []migrationHistory{{namespace: ""}}
	catalog := func(advance, onetap bool) []migrationHistory {
		t.Helper()
		state := &storeState{features: &featureState{composed: true, retainGlobalAuthorityAdvanceHistory: advance}}
		if onetap {
			state.features.oneTap = &oneTapState{}
		}
		got, err := StoreSet{state: state}.globalAuthorityAdvanceMigrationCatalog(ctx, base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (WorkerSet{state: state}).AcknowledgeOneTapGlobalCompromise(ctx, kernel.OneTapGlobalConsumerScope{}); err == nil {
			t.Fatal("the One Tap acknowledgement ran without a composed advance contract")
		}
		return got
	}
	if got := catalog(false, true); len(got) != 1 {
		t.Fatal("One Tap alone installed global-cascade history")
	}
	if got := catalog(true, false); len(got) != 2 || len(got[1].history) != 1 {
		t.Fatal("the advance alone installed the One Tap consumer shape")
	}
	got := catalog(true, true)
	if len(got) != 2 || len(got[1].history) != 7 {
		t.Fatal("advance with One Tap did not install the consumer shape steps")
	}
	want := []string{"identity_global_authority_cascade", "identity_oauth_proxy_global_consumer_expand", "identity_oauth_proxy_global_consumer_validate",
		"identity_risk_global_consumer_expand", "identity_risk_global_consumer_validate", "identity_onetap_global_consumer_expand", "identity_onetap_global_consumer_validate"}
	for i, step := range got[1].history {
		if step.Name() != want[i] || step.Version() != migrations.Version(1500+i) || got[1].owners[step.Version()] != "identity/postgres" {
			t.Fatal("consumer shape steps are not ordered after 1500 under the native owner", i, step.Name(), step.Version())
		}
	}
	guard := got[1].guards[len(got[1].guards)-1]
	if guard.version != 1506 || len(guard.constraints) != 1 || guard.constraints[0] != "global_authority_consumers.global_consumer_ack_shape_v3" {
		t.Fatal("readiness does not require the One Tap consumer shape")
	}
}
