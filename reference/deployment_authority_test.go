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

// Reference owns the global-consumer acknowledgement-shape chain: a composed
// advance always lists it after 1500 (identity/risk is always a consumer), a
// retained advance history lists it only with its own Retain flag, and One Tap
// alone lists nothing. Presence guards name each step's new objects so an
// install outside the ledger is refused, and the One Tap worker needs the
// composed advance contract and a separate operator pool.
func TestGlobalConsumerShapeChainOwnership(t *testing.T) {
	ctx := context.Background()
	base := []migrationHistory{{namespace: ""}}
	catalog := func(history, chain, onetap bool) []migrationHistory {
		t.Helper()
		state := &storeState{features: &featureState{composed: true, retainGlobalAuthorityAdvanceHistory: history, retainGlobalConsumerShapeHistory: chain}}
		if onetap {
			state.features.oneTap = &oneTapState{}
		}
		got, err := StoreSet{state: state}.globalAuthorityAdvanceMigrationCatalog(ctx, base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (WorkerSet{state: state}).AcknowledgeOneTapGlobalCompromise(ctx, nil, kernel.OneTapGlobalConsumerScope{}); err == nil {
			t.Fatal("the One Tap acknowledgement ran without a composed advance contract and operator pool")
		}
		return got
	}
	if got := catalog(false, false, true); len(got) != 1 {
		t.Fatal("One Tap alone installed global-cascade history")
	}
	if got := catalog(true, false, true); len(got) != 2 || len(got[1].history) != 1 {
		t.Fatal("a retained advance history listed the chain without its Retain flag")
	}
	for _, onetap := range []bool{false, true} {
		got := catalog(true, true, onetap)
		if len(got) != 2 || len(got[1].history) != 7 {
			t.Fatal("the advance did not list the consumer shape chain", onetap)
		}
		want := []string{"identity_global_authority_cascade", "identity_oauth_proxy_global_consumer_expand", "identity_oauth_proxy_global_consumer_validate",
			"identity_risk_global_consumer_expand", "identity_risk_global_consumer_validate", "identity_onetap_global_consumer_expand", "identity_onetap_global_consumer_validate"}
		for i, step := range got[1].history {
			if step.Name() != want[i] || step.Version() != migrations.Version(1500+i) || got[1].owners[step.Version()] != "identity/postgres" {
				t.Fatal("consumer shape steps are not ordered after 1500 under the native owner", i, step.Name(), step.Version())
			}
		}
		named := map[migrations.Version][]string{}
		for _, g := range got[1].guards {
			named[g.version] = append(append(named[g.version], g.columns...), g.constraints...)
		}
		if len(named[1501]) != 2 || len(named[1503]) != 0 || len(named[1505]) != 1 || named[1505][0] != "global_authority_consumers.global_consumer_ack_shape_v3" {
			t.Fatal("an out-of-ledger chain install would not be refused by name", named)
		}
	}
	c := StoreConfiguration{RetainGlobalConsumerShapeHistory: true}
	if err := validateGlobalAuthorityAdvanceSelection(c); err == nil {
		t.Fatal("the chain was retained without the advance history")
	}
}
