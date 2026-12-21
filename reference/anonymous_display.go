package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	anonymouspg "github.com/faustbrian/go-identity/anonymous/postgres"
	identityhttp "github.com/faustbrian/go-identity/http"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func anonymousDisplaySelection(c StoreConfiguration) (*anonymouspg.DisplayNameTransferConfig, error) {
	if c.Anonymous == nil || c.Anonymous.Upgrade == nil || !c.Anonymous.Upgrade.DisplayNameTransfer {
		return nil, nil
	}
	if c.PasswordSignup == nil || c.PasswordSignup.Native.FieldSchema.Validate() != nil || c.Anonymous.Signin.FieldSchema.Validate() != nil {
		return nil, identity.InvalidInputError{Field: "reference_anonymous_display"}
	}
	return &anonymouspg.DisplayNameTransferConfig{SourceSchema: c.Anonymous.Signin.FieldSchema, SourceField: c.Anonymous.Signin.DisplayNameField, TargetSchema: c.PasswordSignup.Native.FieldSchema}, nil
}

func anonymousDisplayHistorySelected(c *AnonymousUpgradeConfiguration) bool {
	return c != nil && (c.DisplayNameTransfer || c.DisplayNameTransferHistory)
}

func anonymousDisplayReadinessGuards(state *storeState, history migrationHistory, guards []migrationGuard) []migrationGuard {
	if state == nil || state.features == nil || state.features.anonymous == nil || !state.features.anonymous.displayNameHistory || history.namespace != "identity_anonymous_upgrade_collisions" || history.owners[1] != "identity/anonymous/postgres" {
		return guards
	}
	schema := state.features.anonymous.repository.Schema
	guards = slices.Clone(guards)
	for i := range guards {
		if guards[i].version != 1 || guards[i].schema != schema {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, name := range guards[i].constraints {
			if name == "upgrades.upgrades_collision_scope_v1" {
				// The native display expansion replaces only this CHECK.
				// Readiness checks exact historical ledgers first, including
				// both selected suffixes; discovery must retain original guards.
				guards[i].constraints[j] = "upgrades.upgrades_display_name_scope_v1"
			}
		}
	}
	return guards
}

func anonymousDisplayMigrations(ctx context.Context, catalog []migrationHistory, schema string) ([]migrationHistory, error) {
	for _, selected := range []struct {
		namespace string
		source    migrations.Source
		guards    []migrationGuard
	}{
		{"identity_anonymous_upgrade_display", anonymouspg.UpgradeDisplayNameMigrationSource{Schema: schema, Version: 1}, []migrationGuard{{version: 1, schema: schema, constraints: []string{"upgrades.upgrades_display_name_scope_v1"}}}},
		// Validation introduces no new catalog identity and runs after the
		// expansion's separate committed migration transaction.
		{"identity_anonymous_upgrade_display_validation", anonymouspg.UpgradeDisplayNameValidationMigrationSource{Schema: schema, Version: 1}, nil},
	} {
		history, err := selected.source.Load(ctx)
		if err != nil {
			return nil, err
		}
		catalog = append(catalog, migrationHistory{namespace: selected.namespace, history: history, owners: map[migrations.Version]ModuleID{1: "identity/anonymous/postgres"}, guards: selected.guards})
	}
	return catalog, nil
}

func anonymousDisplayHTTPFeature(c anonymoushttp.FeatureConfig, captcha bool) (identityhttp.Feature, error) {
	if c.Upgrade == nil {
		return identityhttp.Feature{}, identity.InvalidInputError{Field: "reference_anonymous_display_http"}
	}
	upgrade, err := anonymoushttp.NewUpgradeFeatureWithDisplayNameTransfer(*c.Upgrade)
	if err != nil {
		return identityhttp.Feature{}, err
	}
	c.Upgrade = nil
	operations := upgrade.Operations()
	if c.Signin != nil || c.Deletion != nil {
		var siblings identityhttp.Feature
		if captcha {
			siblings, err = anonymoushttp.NewFeatureWithSigninCaptcha(c)
		} else {
			siblings, err = anonymoushttp.NewFeature(c)
		}
		if err != nil {
			return identityhttp.Feature{}, err
		}
		operations = append(siblings.Operations(), operations...)
	}
	return identityhttp.NewFeature(identityhttp.FeatureConfig{ID: "identity/anonymous", Operations: operations})
}
