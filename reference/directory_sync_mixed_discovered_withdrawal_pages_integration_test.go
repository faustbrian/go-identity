//go:build integration

package reference_test

import (
	"context"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	scim "github.com/faustbrian/go-scim"
	scimpostgres "github.com/faustbrian/go-scim/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const referenceDirectoryMixedDiscoveredWithdrawalPages referenceDirectoryMixedRecovery = 4

func TestReferencePostgresDirectoryMixedDiscoveredWithdrawalPages(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, directorySync: true,
		directorySyncStandalone: true, directoryMixedApply: true, directoryMixedRecovery: referenceDirectoryMixedDiscoveredWithdrawalPages,
	})
}

func proveReferenceDirectoryMixedDiscoveredWithdrawalPagesJourney(t *testing.T, ctx context.Context, f liveStores,
	selected reference.StoreConfiguration, deps reference.ReferenceDependencies, configs []deliverypg.WorkerConfig,
	source referenceDirectorySCIMSource, apply reference.DirectoryMixedApplyConfiguration, explicit *reference.DirectoryMixedApplyService,
	request ssopg.DirectoryMixedApplyRequest, status func() referenceDirectoryProjection,
	permission func(*reference.OrganizationService, authorization.Outcome)) [32]byte {
	t.Helper()
	prepareReferenceDirectoryGroupPreviewBinding(t, ctx, selected, deps, configs)
	admin := *selected.DirectorySync
	admin.GroupPreview = reference.DirectoryGroupPreviewValidate
	selected.DirectorySync = &admin
	return proveReferenceDirectoryMixedDiscoveredWithdrawal(t, ctx, f, selected, deps, configs, source, apply, explicit, request, status, permission, 16)
}

func assertReferenceDiscoveredWithdrawalIneligibleFirstPage(t *testing.T, ctx context.Context,
	source referenceDirectorySCIMSource, target string, budget scim.SnapshotBudget) {
	t.Helper()
	original, err := source.groups.ObserveDirectorySource(ctx, source.config.Scope)
	if err != nil {
		t.Fatal("observe the genuine selected source before checking its first native page", err)
	}
	first, err := source.groups.ReadDirectoryUserInventoryPage(ctx, original, budget)
	if err != nil || len(first.Users) != 1 || first.Complete || first.Next == (scimpostgres.DirectoryUserInventoryPageCursor{}) ||
		first.Epoch.Scope != source.config.Scope || first.Epoch.ConnectionVersion != source.config.ConnectionVersion || first.Epoch.Revision == 0 ||
		first.Users[0].ResourceID == target || first.Users[0].State == scimpostgres.DirectoryMembershipUserInactive ||
		first.Users[0].State == scimpostgres.DirectoryMembershipUserDeleted {
		t.Fatal("the first full native page must retain only an ineligible User before the actual withdrawn resource", err)
	}
}
