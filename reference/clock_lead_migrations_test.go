package reference

import (
	"context"
	"slices"
	"testing"
)

// The risk clock-lead swaps follow the shared history and are allocated above
// every shared identity/risk/postgres version, so schema export at a shared
// target never selects a swap before the table it alters.
func TestRiskClockLeadHistoryFollowsSharedTables(t *testing.T) {
	stores := StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "risk_store"}}}
	catalog, err := stores.migrationCatalog(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	lead := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_risk_clock_lead" })
	if lead != 1 || len(catalog[lead].history) != 9 || len(catalog[lead].guards) != 3 {
		t.Fatal("risk clock lead does not directly follow the shared history", lead)
	}
	shared := uint64(0)
	for _, step := range catalog[0].history {
		if catalog[0].owners[step.Version()] == "identity/risk/postgres" {
			shared = max(shared, uint64(step.Version()))
		}
	}
	for _, step := range catalog[lead].history {
		if catalog[lead].owners[step.Version()] != "identity/risk/postgres" || uint64(step.Version()) <= shared {
			t.Fatal("clock-lead step not above every shared risk version", step.Version(), shared)
		}
	}
	captcha, err := captchaClockLeadMigrationHistory(context.Background(), "captcha_store")
	if err != nil || len(captcha.history) != 6 || captcha.history[0].Version() != clockLeadVersionBase {
		t.Fatal("captcha clock lead history", err)
	}
}

// The OAuth preview clock lead directly follows identity_social_oauth in its
// own namespace, above every identity/oauth/postgres version that history
// uses, including the activated maintenance suffix.
func TestProxyPreviewClockLeadFollowsThePreviewHistory(t *testing.T) {
	for _, phase := range []OAuthProxyMaintenanceSchema{0, OAuthProxyMaintenanceActivate} {
		stores := StoreSet{state: &storeState{
			config: VelocityStoreConfiguration{Schema: "preview_risk"}, proxyMaintenance: phase,
			features: &featureState{socialOAuth: &socialOAuthState{schema: "preview_oauth"}, oauthProxyPreview: &oauthProxyPreviewState{}},
		}}
		base, err := (StoreSet{state: &storeState{config: VelocityStoreConfiguration{Schema: "preview_risk"}}}).migrationCatalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		catalog, err := stores.socialOAuthMigrationCatalog(t.Context(), base[:1])
		if err != nil {
			t.Fatal(err)
		}
		preview := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == "identity_social_oauth" })
		if preview < 0 || preview+1 >= len(catalog) || catalog[preview+1].namespace != "identity_social_oauth_preview_clock_lead" {
			t.Fatal("preview clock lead does not directly follow the preview history", phase)
		}
		lead := catalog[preview+1]
		highest := catalog[preview].history[len(catalog[preview].history)-1].Version()
		if len(lead.history) != 3 || lead.history[0].Version() <= highest || len(lead.guards) != 1 {
			t.Fatal("preview clock lead not allocated above the preview history", phase, highest)
		}
	}
}
