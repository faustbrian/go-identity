package postgres

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestSSOProviderDeletionSessionRevocationMigrationSeparatesExpansionAndValidation(t *testing.T) {
	for _, predecessor := range []string{
		"session_revocations_purpose_check",
		"session_revocations_purpose_oidc_v1",
		ssoOIDCLogoutRevocationConstraint,
		ssoSAMLLogoutStartRevocationConstraint,
	} {
		t.Run(predecessor, func(t *testing.T) {
			source := SSOProviderDeletionSessionRevocationMigrationSource{
				Schema: "session_store", Version: 100, ValidationVersion: 101, PreviousConstraint: predecessor,
			}
			var migrationSource migrations.Source = source
			history, err := migrationSource.Load(t.Context())
			if err != nil || len(history) != 2 {
				t.Fatal("known predecessor did not produce separate expansion and validation", err)
			}
			again, err := migrationSource.Load(t.Context())
			if err != nil || len(again) != len(history) {
				t.Fatal("reload caller-allocated history", err)
			}
			for i, name := range []string{
				"identity_session_sso_provider_deletion_session_revocation_expand",
				"identity_session_sso_provider_deletion_session_revocation_validate",
			} {
				migration := history[i]
				if migration.Version() != migrations.Version(100+i) || migration.Name() != name {
					t.Fatal("provider deletion changed the caller-allocated phase identity", i, migration.Version(), migration.Name())
				}
				if migration.TransactionMode() != migrations.TransactionModeDefault || !strings.HasPrefix(migration.UpSQL(), "SET LOCAL lock_timeout = '5s';") {
					t.Fatal("phase does not bound lock acquisition to its own transaction", i)
				}
				if migration.DownSQL() != "" || strings.Contains(migration.UpSQL(), "@") {
					t.Fatal("phase supplied a destructive downgrade or unresolved template", i)
				}
				if migration.UpSQL() != again[i].UpSQL() || migration.Checksum() != again[i].Checksum() {
					t.Fatal("loading the source changed its immutable history", i)
				}
			}
			if strings.Contains(history[0].UpSQL(), "VALIDATE CONSTRAINT") {
				t.Fatal("validation scan shares the exclusive metadata-lock transaction")
			}
			validation := "SET LOCAL lock_timeout = '5s';\nALTER TABLE \"session_store\".session_revocations VALIDATE CONSTRAINT " + predecessor + ";"
			if history[1].UpSQL() != validation {
				t.Fatal("separate validation did not target the exact retained predecessor", history[1].UpSQL())
			}
		})
	}
}

func TestSSOProviderDeletionSessionRevocationMigrationPreservesValidatedPurposePredicateAndName(t *testing.T) {
	for _, predecessor := range []string{
		"session_revocations_purpose_check",
		"session_revocations_purpose_oidc_v1",
		ssoOIDCLogoutRevocationConstraint,
		ssoSAMLLogoutStartRevocationConstraint,
	} {
		t.Run(predecessor, func(t *testing.T) {
			history, err := (SSOProviderDeletionSessionRevocationMigrationSource{
				Schema: "session_store", Version: 100, ValidationVersion: 101, PreviousConstraint: predecessor,
			}).Load(t.Context())
			if err != nil || len(history) != 2 {
				t.Fatal("load provider deletion revocation history", err)
			}
			expansion := history[0].UpSQL()
			for _, required := range []string{
				`LOCK TABLE "session_store".session_revocations IN ACCESS EXCLUSIVE MODE;`,
				"pg_catalog.pg_get_expr(c.conbin,c.conrelid)",
				"FROM pg_catalog.pg_constraint c",
				"a.attrelid=c.conrelid AND a.attname='purpose' AND NOT a.attisdropped",
				`c.conrelid='"session_store".session_revocations'::pg_catalog.regclass`,
				"c.conname='" + predecessor + "' AND c.contype='c' AND c.convalidated",
				"c.conkey=ARRAY[a.attnum]",
				"IF previous_predicate IS NULL THEN",
				"RAISE EXCEPTION USING ERRCODE='55000'",
				"DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK ((%s) OR purpose=%L) NOT VALID",
				"'session_store','" + predecessor + "','" + predecessor + "',previous_predicate,'identity.sso.provider-deletion.session-revoke'",
			} {
				if !strings.Contains(expansion, required) {
					t.Fatal("expansion lost its fail-closed, predicate-preserving contract", required)
				}
			}
			lockAt := strings.Index(expansion, "LOCK TABLE ")
			catalogAt := strings.Index(expansion, "SELECT pg_catalog.pg_get_expr")
			replaceAt := strings.Index(expansion, "EXECUTE pg_catalog.format")
			if lockAt >= catalogAt || catalogAt >= replaceAt {
				t.Fatal("catalog validation and replacement do not share the metadata lock")
			}
			for _, forbidden := range []string{
				"CREATE TABLE", "DROP TABLE", "ADD COLUMN", "DROP COLUMN", "TRUNCATE ",
				"UPDATE ", "DELETE ", "INSERT ", "CASCADE", "IF EXISTS", "IF NOT EXISTS",
			} {
				if strings.Contains(expansion, forbidden) {
					t.Fatal("expansion changes stored records or hides a predecessor mismatch", forbidden)
				}
			}
		})
	}
}

func TestSSOProviderDeletionSessionRevocationMigrationRejectsInvalidAllocationAndPredecessor(t *testing.T) {
	valid := SSOProviderDeletionSessionRevocationMigrationSource{
		Schema: "session_store", Version: 100, ValidationVersion: 101, PreviousConstraint: "session_revocations_purpose_check",
	}
	tests := map[string]SSOProviderDeletionSessionRevocationMigrationSource{"zero source": {}}
	for _, schema := range []string{"", "public", "identity", "pg_catalog", "information_schema", "SessionStore", "9store", "session_store';--", strings.Repeat("s", 64)} {
		source := valid
		source.Schema = schema
		tests["schema "+schema] = source
	}
	for _, predecessor := range []string{"foreign_check", "session_revocations_purpose_admin_v1", "session_revocations_purpose_check';--"} {
		source := valid
		source.PreviousConstraint = predecessor
		tests["predecessor "+predecessor] = source
	}
	for _, version := range []migrations.Version{0, migrations.Version(math.MaxInt64) + 1, migrations.Version(math.MaxUint64)} {
		source := valid
		source.Version = version
		tests["expansion "+strconv.FormatUint(uint64(version), 10)] = source
	}
	for _, version := range []migrations.Version{0, 99, 100, migrations.Version(math.MaxInt64) + 1, migrations.Version(math.MaxUint64)} {
		source := valid
		source.ValidationVersion = version
		tests["validation "+strconv.FormatUint(uint64(version), 10)] = source
	}
	for name, source := range tests {
		t.Run(name, func(t *testing.T) {
			var invalid identity.InvalidInputError
			if history, err := source.Load(t.Context()); !errors.As(err, &invalid) || history != nil || invalid.Field != "session_sso_provider_deletion_session_revocation_migration" {
				t.Fatal("invalid allocation produced migration history", err)
			}
		})
	}
	var invalid identity.InvalidInputError
	if history, err := valid.Load(nil); !errors.As(err, &invalid) || history != nil {
		t.Fatal("nil context produced migration history", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := valid.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("cancellation produced history or lost its cause", err)
	}
}

func TestSSOProviderDeletionSessionRevocationMigrationAcceptsMaximumSupportedAllocation(t *testing.T) {
	source := SSOProviderDeletionSessionRevocationMigrationSource{
		Schema: strings.Repeat("s", 63), Version: migrations.Version(math.MaxInt64) - 1,
		ValidationVersion: migrations.Version(math.MaxInt64), PreviousConstraint: "session_revocations_purpose_check",
	}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != source.Version || history[1].Version() != source.ValidationVersion {
		t.Fatal("valid maximum schema/version allocation rejected", err)
	}
}

func TestSSOProviderDeletionSessionRevocationMigrationEmptySelectorIsStableAndSelectsTheSoleGuard(t *testing.T) {
	source := SSOProviderDeletionSessionRevocationMigrationSource{Schema: "session_store", Version: 100, ValidationVersion: 101}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("empty selector did not return expansion and validation", err)
	}
	again, err := source.Load(t.Context())
	if err != nil || len(again) != 2 {
		t.Fatal("reload of the selected history failed", err)
	}
	for i, name := range []string{"identity_session_sso_provider_deletion_session_revocation_expand", "identity_session_sso_provider_deletion_session_revocation_validate"} {
		migration := history[i]
		if migration.Version() != migrations.Version(100+i) || migration.Name() != name || migration.TransactionMode() != migrations.TransactionModeDefault || migration.DownSQL() != "" {
			t.Fatal("selected history changed phase identity or supplied a downgrade", i)
		}
		if migration.UpSQL() != again[i].UpSQL() || migration.Checksum() != again[i].Checksum() {
			t.Fatal("selected history is not stable between loads", i)
		}
		if !strings.HasPrefix(migration.UpSQL(), "SET LOCAL lock_timeout = '5s';") || strings.Contains(migration.UpSQL(), "@") {
			t.Fatal("selected history has unbounded locking or unresolved placeholders", i)
		}
		for _, required := range []string{
			"SELECT count(*), min(c.conname::text) INTO predecessor_count, previous_constraint",
			"c.conname IN ('session_revocations_purpose_check','session_revocations_purpose_oidc_v1','session_revocations_purpose_sso_oidc_v1','session_revocations_purpose_sso_saml_v1')",
			"IF predecessor_count<>1 THEN",
			"c.conname=previous_constraint AND c.contype='c'",
			"a.attname='purpose' AND NOT a.attisdropped",
			"c.conkey=ARRAY[a.attnum]",
			"RAISE EXCEPTION USING ERRCODE='55000'",
		} {
			if !strings.Contains(migration.UpSQL(), required) {
				t.Fatal("selected phase does not reject an absent, ambiguous or malformed known guard", i, required)
			}
		}
	}
	expansion := history[0].UpSQL()
	for _, required := range []string{
		`LOCK TABLE "session_store".session_revocations IN ACCESS EXCLUSIVE MODE;`,
		"c.conname=previous_constraint AND c.contype='c' AND c.convalidated",
		"DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK ((%s) OR purpose=%L) NOT VALID",
		"'session_store',previous_constraint,previous_constraint,previous_predicate,'identity.sso.provider-deletion.session-revoke'",
	} {
		if !strings.Contains(expansion, required) {
			t.Fatal("selected expansion does not keep the sole validated guard's name and predicate", required)
		}
	}
	if strings.Contains(expansion, "VALIDATE CONSTRAINT") {
		t.Fatal("selected validation shares the exclusive metadata-lock phase")
	}
	validation := history[1].UpSQL()
	for _, required := range []string{
		`LOCK TABLE "session_store".session_revocations IN SHARE UPDATE EXCLUSIVE MODE;`,
		"previous_predicate IS NULL OR pg_catalog.strpos(previous_predicate,pg_catalog.quote_literal('identity.sso.provider-deletion.session-revoke'))=0",
		"ALTER TABLE %I.session_revocations VALIDATE CONSTRAINT %I",
	} {
		if !strings.Contains(validation, required) {
			t.Fatal("selected validation does not require and validate the provider-deletion guard", required)
		}
	}
	for _, forbidden := range []string{"ACCESS EXCLUSIVE MODE", "DROP CONSTRAINT", "ADD CONSTRAINT", "AND c.convalidated"} {
		if strings.Contains(validation, forbidden) {
			t.Fatal("validation rewrites the guard, blocks writers or rejects its NOT VALID predecessor", forbidden)
		}
	}
}
