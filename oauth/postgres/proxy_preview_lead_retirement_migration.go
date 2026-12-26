package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ProxyPreviewLeadRetirementMigrationSource enables preview retirement on a
// preview binding table and gives it the clock lead in one history. It is the
// retirement equivalent of ProxyRetirementMigrationSource with
// kernel.OAuthProxyRetirePreview for a table whose shape check may already be
// the clock lead: that source drops proxy_preview_bindings_check2 by name and
// fails with SQLSTATE 42704 once ProxyPreviewClockLeadMigrationSource has
// replaced it. Consumers who installed the clock lead use this source to
// enable retirement; it also accepts the base check, so it serves either
// predecessor.
//
// It adds the three nullable retirement columns and replaces the installed
// shape check, the base check2 or the base clock-lead check, with the
// retirement shape whose cross-database orderings admit
// identity.MaximumStampLead: settled_at and retired_at may precede issued_at by
// up to the lead. When done, the replacement carries the clock-lead name and
// binding, so ProxyPreviewClockLeadMigrationSource applied afterwards finds
// its own check and changes nothing. A table that already has the plain
// retirement shape is refused: give it the lead with
// ProxyPreviewClockLeadMigrationSource instead.
//
// Allocate Version..Version+2 after ProxyPreviewBindingMigrationSource and,
// when installed, after ProxyPreviewClockLeadMigrationSource. Do not combine
// it with ProxyRetirementMigrationSource for the preview table. Install it
// before enabling the retirement writer. The three stages commit separately:
// expand adds the columns and the replacement NOT VALID under a temporary
// name, validate scans without an ACCESS EXCLUSIVE lock, and cutover drops
// the original, renames the replacement to the clock-lead name and binds it.
// The original holds until cutover, no row is rewritten, and each stage is
// safe to rerun. Every stage refuses a same-named check it did not add with
// SQLSTATE 55000.
type ProxyPreviewLeadRetirementMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = ProxyPreviewLeadRetirementMigrationSource{}

const (
	// proxyPreviewLeadRetirementShape is the replacement's name until cutover.
	proxyPreviewLeadRetirementShape = "proxy_preview_bindings_lead_retirement_shape"
	// proxyPreviewLeadRetirementMarker prefixes the comment binding the
	// temporary replacement to this migration. The expression digest that
	// follows is for diagnosis only; ownership is read from the marker alone,
	// so a PostgreSQL major upgrade that prints expressions differently still
	// recognises both the temporary and the clock-lead check.
	proxyPreviewLeadRetirementMarker = "identity.oauth.proxy-preview-lead-retirement.v1:"
)

// Load returns the three pure migration stages; invalid allocation or context
// returns no history.
func (s ProxyPreviewLeadRetirementMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_lead_retirement_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	table := rpQuotedSchema(s.Schema) + ".proxy_preview_bindings"
	quote := func(sql string) string { return strings.ReplaceAll(sql, "'", "''") }
	relation := "pg_catalog.to_regclass('" + quote(table) + "')"
	const lock = "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\n"
	bound := func(marker string) string {
		return "coalesce(bool_and(pg_catalog.starts_with(pg_catalog.obj_description(c.oid,'pg_constraint'),'" + marker + "')),false)"
	}
	// base and retirement report the validated original shapes; lead the
	// clock-lead check, bound to ProxyPreviewClockLeadMigrationSource, and done
	// whether it already holds the retirement expression; temporary the
	// replacement this source adds before cutover.
	declare := "DECLARE base boolean; retirement boolean; lead boolean; leadOwned boolean; done boolean; temporary boolean; temporaryValidated boolean; temporaryOwned boolean;\nBEGIN\n" +
		"SELECT count(*)=1 INTO base FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.convalidated AND c.conname='" + proxyPreviewBaseShape + "';\n" +
		"SELECT count(*)=1 INTO retirement FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.conname='" + proxyPreviewRetirementShape + "';\n" +
		"SELECT count(*)=1, " + bound(proxyPreviewClockLeadMarker) + ", coalesce(bool_and(c.convalidated AND pg_catalog.pg_get_expr(c.conbin,c.conrelid) LIKE '%retired_at%'),false) INTO lead, leadOwned, done FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.conname='" + proxyPreviewClockLeadShape + "';\n" +
		"SELECT count(*)=1, coalesce(bool_and(c.convalidated),false), " + bound(proxyPreviewLeadRetirementMarker) + " INTO temporary, temporaryValidated, temporaryOwned FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.conname='" + proxyPreviewLeadRetirementShape + "';\n" +
		"IF lead AND NOT leadOwned THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE=pg_catalog.format('identity oauth lead retirement: %s on %s is not the clock-lead check', '" + proxyPreviewClockLeadShape + "', '" + quote(table) + "'); END IF;\n" +
		"IF temporary AND NOT temporaryOwned THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE=pg_catalog.format('identity oauth lead retirement: %s on %s is not the check this migration installed', '" + proxyPreviewLeadRetirementShape + "', '" + quote(table) + "'); END IF;\n" +
		"IF retirement THEN RAISE EXCEPTION 'identity oauth lead retirement: % already has the plain retirement shape; install ProxyPreviewClockLeadMigrationSource instead', '" + quote(table) + "'; END IF;\n" +
		"IF base AND lead THEN RAISE EXCEPTION 'identity oauth lead retirement: both preview shape checks on %', '" + quote(table) + "'; END IF;\n"
	block := func(body string) string {
		return "DO $identity_lead_retirement$\n" + declare + body + "END\n$identity_lead_retirement$;\n"
	}
	comment := func(name, marker string) string {
		return "EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT " + name + " ON " + quote(table) + " IS %L', '" + marker + "' || (SELECT pg_catalog.md5(pg_catalog.pg_get_expr(c.conbin,c.conrelid)) FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.conname='" + name + "'));\n"
	}
	expand := block("IF NOT done AND NOT temporary THEN\n" +
		"IF NOT base AND NOT lead THEN RAISE EXCEPTION 'identity oauth lead retirement: preview shape check missing on %', '" + quote(table) + "'; END IF;\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" ADD COLUMN IF NOT EXISTS retirement_source_command_id bytea, ADD COLUMN IF NOT EXISTS retirement_source_version numeric, ADD COLUMN IF NOT EXISTS retired_at timestamptz") + "';\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" ADD CONSTRAINT "+proxyPreviewLeadRetirementShape+" CHECK("+proxyPreviewRetirementLeadShape()+") NOT VALID") + "';\n" +
		comment(proxyPreviewLeadRetirementShape, proxyPreviewLeadRetirementMarker) +
		"END IF;\n")
	validate := block("IF NOT done THEN\n" +
		"IF NOT temporary THEN RAISE EXCEPTION 'identity oauth lead retirement: replacement check missing on %', '" + quote(table) + "'; END IF;\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" VALIDATE CONSTRAINT "+proxyPreviewLeadRetirementShape) + "';\n" +
		"END IF;\n")
	cutover := block("IF NOT done THEN\n" +
		"IF NOT temporary OR NOT temporaryValidated THEN RAISE EXCEPTION 'identity oauth lead retirement: replacement check not validated on %', '" + quote(table) + "'; END IF;\n" +
		"IF lead THEN EXECUTE '" + quote("ALTER TABLE "+table+" DROP CONSTRAINT "+proxyPreviewClockLeadShape) + "'; END IF;\n" +
		"IF base THEN EXECUTE '" + quote("ALTER TABLE "+table+" DROP CONSTRAINT "+proxyPreviewBaseShape) + "'; END IF;\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" RENAME CONSTRAINT "+proxyPreviewLeadRetirementShape+" TO "+proxyPreviewClockLeadShape) + "';\n" +
		comment(proxyPreviewClockLeadShape, proxyPreviewClockLeadMarker) +
		"END IF;\n")
	stages := []struct{ name, sql string }{
		{"identity_oauth_proxy_preview_lead_retirement_expand", lock + expand},
		{"identity_oauth_proxy_preview_lead_retirement_validate", lock + validate},
		{"identity_oauth_proxy_preview_lead_retirement_cutover", lock + cutover},
	}
	history := make([]migrations.Migration, 0, len(stages))
	for i, stage := range stages {
		migration, err := migrations.NewMigration(s.Version+migrations.Version(i), stage.name, migrations.TransactionModeDefault, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, migration)
	}
	return history, nil
}
