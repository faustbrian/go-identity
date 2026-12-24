package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// The delete purpose follows the lifecycle step (28) or, in graphs whose
// anonymous-upgrade (30) or passkey (40..42) history replaced it, the last
// of those; both stay below user anonymization's 60.
const (
	organizationDeletionPasswordFirst         = 29
	organizationDeletionReplacedPasswordFirst = 50
)

func (s StoreSet) organizationActionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	n := s.state.features.organization
	if n.transferProofs == nil && n.lifecycleProofs == nil && n.deletion == nil {
		return catalog, nil
	}
	present := func(name string) bool {
		return slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == name })
	}
	owned := func() []migrations.Migration {
		var out []migrations.Migration
		for _, h := range catalog {
			for _, step := range h.history {
				if h.owners[step.Version()] == "identity/password/postgres" {
					out = append(out, step)
				}
			}
		}
		return out
	}
	appendLast := func(namespace string, version migrations.Version, source migrations.Source, purpose string) error {
		steps, err := source.Load(ctx)
		if err != nil {
			return err
		}
		catalog = append(catalog, migrationHistory{namespace: namespace, history: steps[len(steps)-1:], owners: map[migrations.Version]ModuleID{version: "identity/password/postgres"}, guards: []migrationGuard{{version: version, schema: "identity_password", constraints: []string{"reauthentication_records.reauthentication_consumption_complete"}, constraintValue: purpose}}})
		return nil
	}
	// Keep the existing physical allocation even without username selection.
	if !present("identity_username_actions") {
		if err := appendLast("identity_username_actions", 21, passwordpg.ActionReauthenticationMigrationSource{Base: fixedMigrationSource(owned()), Version: 21}, "identity.username.update"); err != nil {
			return nil, err
		}
	}
	// Native anonymous30/passkey40+ CHECKs already retain both lifecycle
	// purposes. Never install older SQL over their consumed records, even
	// with handlers off: storage selection retains the installed histories.
	replaced := present("identity_anonymous_upgrade_password") || present("identity_passkey_password")
	if n.lifecycleProofs != nil && !present("identity_organization_actions") && !replaced {
		if err := appendLast("identity_organization_actions", 28, passwordpg.OrganizationLifecycleReauthenticationMigrationSource{Base: fixedMigrationSource(owned()), Version: 28}, "identity.organization.restore"); err != nil {
			return nil, err
		}
	}
	if n.deletion != nil && !present("identity_organization_deletion_actions") {
		// The delete purpose extends whichever installed predicate carries the
		// lifecycle purposes: the lifecycle step, or an anonymous-upgrade or
		// passkey replacement. Later stacked suffixes (user anonymization at
		// 60, self-service deletion, security-key enrollment) authenticate it
		// as a predecessor. Enabling deletion after one of those is already
		// applied changes their composed SQL, and BuildStatus refuses it as
		// MigrationIncompatible; that store needs an explicit migration plan.
		if !present("identity_organization_actions") && !replaced {
			return nil, identity.InvalidInputError{Field: "reference_organization_deletion_password_history"}
		}
		first := migrations.Version(organizationDeletionPasswordFirst)
		if replaced {
			first = organizationDeletionReplacedPasswordFirst
		}
		passwords := owned()
		steps, err := (passwordpg.OrganizationDeletionReauthenticationMigrationSource{Base: fixedMigrationSource(passwords), AddVersion: first, ValidateVersion: first + 1, CutoverVersion: first + 2}).Load(ctx)
		if err != nil {
			return nil, err
		}
		steps = steps[len(passwords):]
		h := migrationHistory{namespace: "identity_organization_deletion_actions", history: steps, owners: make(map[migrations.Version]ModuleID, len(steps)),
			guards: []migrationGuard{{version: first + 2, schema: "identity_password", constraints: []string{"reauthentication_records.reauthentication_consumption_complete"}, constraintValue: "identity.organization.delete"}}}
		for _, step := range steps {
			h.owners[step.Version()] = "identity/password/postgres"
		}
		catalog = append(catalog, h)
	}
	return catalog, nil
}
