package reference

import (
	"slices"
	"testing"
	"time"

	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// selfDeletionMigrationBase is the predecessor catalog both deletion
// profiles build on: the kernel with privacy and the anonymization fence,
// the administrative role assignments, and the password lineage with its
// anonymization consumption.
func selfDeletionMigrationBase(t *testing.T) []migrationHistory {
	t.Helper()
	ctx := t.Context()
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 150}
	kernelSteps, err := privacy.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fenced, err := (kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 151, ValidationVersion: 152}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	roles, err := (kernel.AdminRoleAssignmentMigrationSource{Base: fixedMigrationSource(kernelSteps), Version: adminRoleAssignmentVersion}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	passwords, err := (passwordpg.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	anonymized, err := (passwordpg.UserAnonymizeConsumptionMigrationSource{Base: fixedMigrationSource(passwords), AddVersion: 60, ValidateVersion: 61, CutoverVersion: 62}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	owned := func(namespace string, owner ModuleID, steps []migrations.Migration) migrationHistory {
		h := migrationHistory{namespace: namespace, history: steps, owners: map[migrations.Version]ModuleID{}}
		for _, step := range steps {
			h.owners[step.Version()] = owner
		}
		return h
	}
	return []migrationHistory{
		owned("identity", "identity/postgres", kernelSteps),
		owned("identity_user_anonymization", "identity/postgres", fenced[len(kernelSteps):]),
		owned(adminRoleAssignmentHistory, "identity/postgres", roles[len(kernelSteps):]),
		owned("identity_password", "identity/password/postgres", passwords),
		owned("identity_password_user_anonymization", "identity/password/postgres", anonymized[len(passwords):]),
	}
}

func selfDeletionCatalog(t *testing.T, admin, self bool) []migrationHistory {
	t.Helper()
	features := &featureState{}
	if admin {
		features.adminAuthorization = &adminAuthorizationState{config: AdminAuthorizationConfiguration{UserDelete: &AdminUserDeleteConfiguration{Organizations: OrganizationsAbsent}}}
	}
	if self {
		features.selfDeletion = &selfDeletionState{}
	}
	catalog, err := (StoreSet{state: &storeState{features: features}}).adminUserDeleteMigrationCatalog(t.Context(), selfDeletionMigrationBase(t))
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func deletionNamespace(catalog []migrationHistory, namespace string) []migrations.Migration {
	for _, h := range catalog {
		if h.namespace == namespace {
			return h.history
		}
	}
	return nil
}

func installedRecords(t *testing.T, steps []migrations.Migration) []migrations.Record {
	t.Helper()
	records := make([]migrations.Record, len(steps))
	for i, step := range steps {
		record, err := migrations.NewRecord(migrations.RecordKindMigration, step.Version(), step.Name(), step.Checksum(), time.Unix(1700000000, 0), time.Millisecond, false)
		if err != nil {
			t.Fatal(err)
		}
		records[i] = record
	}
	return records
}

// Enabling either deletion profile after the other plans cleanly: every
// installed namespace stays a prefix of its new history.
func TestDeletionProfilesPlanCleanlyInEitherOrder(t *testing.T) {
	for name, order := range map[string][2][2]bool{
		"admin after self": {{false, true}, {true, true}},
		"self after admin": {{true, false}, {true, true}},
	} {
		t.Run(name, func(t *testing.T) {
			before, after := selfDeletionCatalog(t, order[0][0], order[0][1]), selfDeletionCatalog(t, order[1][0], order[1][1])
			for _, namespace := range []string{userDeletionHistory, userSelfDeletionHistory} {
				installed := deletionNamespace(before, namespace)
				if _, err := migrations.PlanUp(deletionNamespace(after, namespace), installedRecords(t, installed)); err != nil {
					t.Fatal("enabling the other profile does not plan over the installed history", namespace, err)
				}
			}
		})
	}
	admission := deletionNamespace(selfDeletionCatalog(t, false, true), userDeletionHistory)
	if len(admission) != 1 || admission[0].Version() != userDeletionAdmissionVersion {
		t.Fatal("self-service deletion alone changed the shared admission history")
	}
	consumption := deletionNamespace(selfDeletionCatalog(t, true, true), userSelfDeletionHistory)
	if len(consumption) != 3 || consumption[0].Version() != selfDeletionPasswordFirst || deletionNamespace(selfDeletionCatalog(t, true, false), userSelfDeletionHistory) != nil {
		t.Fatal("self-service proof consumption is not its own namespace")
	}
	// One shared namespace would insert the admin receipt below the
	// installed proof consumption.
	shared := slices.Concat(deletionNamespace(selfDeletionCatalog(t, true, true), userDeletionHistory), consumption)
	if _, err := migrations.PlanUp(shared, installedRecords(t, slices.Concat(admission, consumption))); err == nil {
		t.Fatal("the shared-namespace control planned; the test cannot tell the layouts apart")
	}
}

// Self-service deletion reading shared organization tables requires the
// organization owner's history exactly as administrator deletion does, once
// even when both read them, and not when organizations are absent or the
// graph composes the organization owner itself.
func TestSelfDeletionSharedOrganizationsAreRequired(t *testing.T) {
	catalog := func(admin, self AdminUserDeleteOrganizations, composed bool) []migrations.Migration {
		t.Helper()
		features := &featureState{}
		if admin != 0 {
			features.adminAuthorization = &adminAuthorizationState{config: AdminAuthorizationConfiguration{UserDelete: &AdminUserDeleteConfiguration{Organizations: admin}}}
		}
		if self != 0 {
			features.selfDeletion = &selfDeletionState{organizations: self}
		}
		if composed {
			features.organization = &organizationState{}
		}
		out, err := (StoreSet{state: &storeState{features: features}}).adminUserDeleteMigrationCatalog(t.Context(), selfDeletionMigrationBase(t))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		var history []migrations.Migration
		for _, h := range out {
			if h.namespace == OrganizationMigrationNamespace {
				n++
				history = h.history
			}
		}
		if n > 1 {
			t.Fatal("organization history required more than once")
		}
		return history
	}
	for name, c := range map[string]struct {
		admin, self AdminUserDeleteOrganizations
		composed    bool
		required    bool
	}{
		"self shared":                 {0, OrganizationsShared, false, true},
		"self absent":                 {0, OrganizationsAbsent, false, false},
		"admin absent, self shared":   {OrganizationsAbsent, OrganizationsShared, false, true},
		"both shared":                 {OrganizationsShared, OrganizationsShared, false, true},
		"self shared, owner composed": {0, OrganizationsShared, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := catalog(c.admin, c.self, c.composed) != nil; got != c.required {
				t.Fatal("organization history required", got)
			}
		})
	}
}
