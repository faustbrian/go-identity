package reference

import (
	"errors"
	"slices"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func organizationDeletionPasswordCatalog(t *testing.T, namespace string) []migrationHistory {
	t.Helper()
	base, err := (passwordpg.MigrationSource{}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	action, err := (passwordpg.ActionReauthenticationMigrationSource{Base: fixedMigrationSource(base), Version: 21}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog := []migrationHistory{{namespace: "identity_password", history: base, owners: make(map[migrations.Version]ModuleID)}, {namespace: "identity_username_actions", history: action[len(action)-1:], owners: map[migrations.Version]ModuleID{21: "identity/password/postgres"}}}
	for _, step := range base {
		catalog[0].owners[step.Version()] = "identity/password/postgres"
	}
	if namespace != "" {
		var source migrations.Source = passwordpg.AnonymousUpgradeReauthenticationMigrationSource{Base: fixedMigrationSource(action), Version: 30}
		if namespace == "identity_passkey_password" {
			source = passwordpg.PasskeyReauthenticationMigrationSource{Base: fixedMigrationSource(action), Version: 40}
		}
		history, err := source.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		last := history[len(history)-1]
		catalog = append(catalog, migrationHistory{namespace: namespace, history: history[len(history)-1:], owners: map[migrations.Version]ModuleID{last.Version(): "identity/password/postgres"}})
	}
	return catalog
}

func TestOrganizationDeletionExtendsTheLifecyclePurpose(t *testing.T) {
	s := StoreSet{state: &storeState{features: &featureState{organization: &organizationState{lifecycleProofs: &passwordpg.Repository{}, deletion: &organizationDeletionState{}}}}}
	got, err := s.organizationActionMigrationCatalog(t.Context(), organizationDeletionPasswordCatalog(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(got, func(h migrationHistory) bool { return h.namespace == "identity_organization_deletion_actions" })
	if i < 0 || len(got[i].history) != 3 || got[i].history[0].Version() != 29 || got[i].history[2].Version() != 31 || len(got[i].guards) != 1 || got[i].guards[0].constraintValue != "identity.organization.delete" {
		t.Fatal("the delete purpose was not appended after the lifecycle purpose")
	}
	if slices.IndexFunc(got, func(h migrationHistory) bool { return h.namespace == "identity_organization_actions" }) > i {
		t.Fatal("the delete purpose precedes the lifecycle purpose")
	}
}

func TestOrganizationDeletionComposesOverReplacedPasswordHistories(t *testing.T) {
	for _, namespace := range []string{"identity_anonymous_upgrade_password", "identity_passkey_password"} {
		s := StoreSet{state: &storeState{features: &featureState{organization: &organizationState{lifecycleProofs: &passwordpg.Repository{}, deletion: &organizationDeletionState{}}}}}
		got, err := s.organizationActionMigrationCatalog(t.Context(), organizationDeletionPasswordCatalog(t, namespace))
		if err != nil {
			t.Fatal("deletion did not compose over a replaced lifecycle history", namespace, err)
		}
		if slices.ContainsFunc(got, func(h migrationHistory) bool { return h.namespace == "identity_organization_actions" }) {
			t.Fatal("the older lifecycle CHECK was scheduled over a replaced history", namespace)
		}
		i := slices.IndexFunc(got, func(h migrationHistory) bool { return h.namespace == "identity_organization_deletion_actions" })
		if i < 0 || len(got[i].history) != 3 || got[i].history[0].Version() != organizationDeletionReplacedPasswordFirst || !strings.Contains(got[i].history[2].UpSQL(), "'identity.organization.delete'") {
			t.Fatal("the delete purpose was not appended after the replaced history", namespace)
		}
	}
}

func TestOrganizationDeletionRefusesAHistoryWithoutLifecyclePurposes(t *testing.T) {
	s := StoreSet{state: &storeState{features: &featureState{organization: &organizationState{deletion: &organizationDeletionState{}}}}}
	var invalid identity.InvalidInputError
	if _, err := s.organizationActionMigrationCatalog(t.Context(), organizationDeletionPasswordCatalog(t, "")); !errors.As(err, &invalid) || invalid.Field != "reference_organization_deletion_password_history" {
		t.Fatal("deletion composed without a lifecycle-bearing predicate", err)
	}
}
