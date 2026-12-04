package reference

import (
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestOAuthConfidentialOIDCPairwiseHistoryKeepsInstalledIssuerPrefix(t *testing.T) {
	const schema = "oauth_store"
	const owner ModuleID = "oauth-server/postgres"
	base, err := oauthConfidentialOIDCMigrationHistory(t.Context(), schema)
	if err != nil {
		t.Fatal(err)
	}
	pairwise, err := oauthConfidentialOIDCPairwiseMigrationHistory(t.Context(), schema)
	if err != nil {
		t.Fatal(err)
	}
	native, err := (oauthpg.PairwiseMigrationSource{
		Base: fixedMigrationSource(base.history), Schema: schema, Version: oauthConfidentialOIDCPairwiseMigrationVersion,
	}).Load(t.Context())
	if err != nil || len(pairwise.history) != 1 || pairwise.namespace == base.namespace ||
		!slices.Equal(pairwise.history, native[len(base.history):]) {
		t.Fatal("pairwise history did not select the exact native addition independently", err)
	}
	installed := oidcLogoutMigrationRecords(t, base.history)
	basePlan, err := migrations.PlanUp(base.history, installed)
	if err != nil || len(basePlan.Steps()) != 0 {
		t.Fatal("selecting pairwise required writes to the installed issuer history", err)
	}
	suffix, err := migrations.PlanUp(pairwise.history, nil)
	if err != nil || len(suffix.Steps()) != 1 || pairwise.project(nil)[owner].Compatibility != MigrationRequired {
		t.Fatal("missing pairwise history did not plan exactly the independent migration", err)
	}
	installedSuffix := oidcLogoutMigrationRecords(t, pairwise.history)
	projection := pairwise.project(installedSuffix)[owner]
	if projection.Compatibility != MigrationCompatible || projection.CurrentVersion != oauthConfidentialOIDCPairwiseMigrationVersion {
		t.Fatal("the independently installed native addition did not become ready")
	}
}
