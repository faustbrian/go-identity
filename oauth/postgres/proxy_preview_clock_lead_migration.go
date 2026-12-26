package postgres

import (
	"context"
	"math"
	"strconv"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// rpClockLeadInterval is identity.MaximumStampLead as a PostgreSQL interval.
var rpClockLeadInterval = "interval '" + strconv.FormatInt(identity.MaximumStampLead.Microseconds(), 10) + " microseconds'"

// proxyRetiredPreviewProvenance is proxyRetiredProvenance for the preview
// table, where retired_at is the preview database's time and issued_at the
// production database's: retired_at may trail issued_at by up to
// identity.MaximumStampLead.
var proxyRetiredPreviewProvenance = strings.Replace(proxyRetiredProvenance, "retired_at>=issued_at", "retired_at+"+rpClockLeadInterval+">=issued_at", 1)

// ProxyPreviewClockLeadMigrationSource lets a preview binding record a
// settlement or retirement time up to identity.MaximumStampLead before its
// issue time. issued_at comes from the production database, while settled_at
// and retired_at come from the preview database, so the shape check's
// settled_at>=issued_at and retired_at>=issued_at order two databases' clocks
// and refuse a settlement whenever the preview database trails production.
//
// It replaces whichever preview shape check is installed: the base check
// from ProxyPreviewBindingMigrationSource (proxy_preview_bindings_check2) or
// the retirement shape from ProxyRetirementMigrationSource with
// kernel.OAuthProxyRetirePreview (proxy_preview_bindings_retirement_shape).
// The replacement keeps every other predicate and adds the lead only to those
// two orderings.
//
// Allocate Version..Version+2 after ProxyPreviewBindingMigrationSource and,
// when the deployment uses preview retirement, after both
// ProxyRetirementMigrationSource preview stages. Install it before deploying
// code that admits the lead. To enable preview retirement after the clock
// lead, install ProxyPreviewLeadRetirementMigrationSource: it keeps the lead.
// ProxyRetirementMigrationSource for the preview table still fails loudly
// after the clock lead, at its expand, which drops the base check by name,
// and leaves the installed constraints and rows unchanged.
// The three stages commit separately: expand adds the replacement NOT VALID,
// validate scans without an ACCESS EXCLUSIVE lock, and cutover drops the
// original. The original holds until cutover, so no stage admits a row the
// previous stage refused, and no row is rewritten. Each stage is safe to rerun.
// Expand binds the replacement to this migration with a comment starting with
// its marker (ownership is read from the marker alone, so a PostgreSQL major
// upgrade that prints the expression differently still reruns); a same-named
// check without that binding is
// foreign, and every stage refuses it with SQLSTATE 55000 instead of adopting
// it and dropping the original.
type ProxyPreviewClockLeadMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = ProxyPreviewClockLeadMigrationSource{}

// Load returns the three pure migration stages; invalid allocation or context
// returns no history.
func (s ProxyPreviewClockLeadMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_clock_lead_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	table := rpQuotedSchema(s.Schema) + ".proxy_preview_bindings"
	relation := "pg_catalog.to_regclass('" + strings.ReplaceAll(table, "'", "''") + "')"
	quote := func(sql string) string { return strings.ReplaceAll(sql, "'", "''") }
	const lock = "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\n"
	// owned reports whether the replacement carries this source's binding: a
	// comment starting with proxyPreviewClockLeadMarker, written when expand
	// added it. A same-named check without it is foreign and every stage
	// refuses it with SQLSTATE 55000 instead of adopting it.
	declare := "DECLARE base boolean; retirement boolean; present boolean; validated boolean; owned boolean;\nBEGIN\n" +
		"SELECT count(*)=1 INTO base FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.convalidated AND c.conname='" + proxyPreviewBaseShape + "';\n" +
		"SELECT count(*)=1 INTO retirement FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.convalidated AND c.conname='" + proxyPreviewRetirementShape + "';\n" +
		"SELECT count(*)=1, coalesce(bool_and(c.convalidated),false), coalesce(bool_and(pg_catalog.starts_with(pg_catalog.obj_description(c.oid,'pg_constraint'),'" + proxyPreviewClockLeadMarker + "')),false) INTO present, validated, owned FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.conname='" + proxyPreviewClockLeadShape + "';\n" +
		"IF base AND retirement THEN RAISE EXCEPTION 'identity oauth clock lead: both preview shape checks on %', '" + quote(table) + "'; END IF;\n" +
		"IF present AND NOT owned THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE=pg_catalog.format('identity oauth clock lead: %s on %s is not the check this migration installed', '" + proxyPreviewClockLeadShape + "', '" + quote(table) + "'); END IF;\n"
	block := func(body string) string {
		return "DO $identity_clock_lead$\n" + declare + body + "END\n$identity_clock_lead$;\n"
	}
	add := func(shape string) string {
		return "EXECUTE '" + quote("ALTER TABLE "+table+" ADD CONSTRAINT "+proxyPreviewClockLeadShape+" CHECK("+shape+") NOT VALID") + "';\n" +
			"EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT " + proxyPreviewClockLeadShape + " ON " + quote(table) + " IS %L', '" + proxyPreviewClockLeadMarker + "' || (SELECT pg_catalog.md5(pg_catalog.pg_get_expr(c.conbin,c.conrelid)) FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.conname='" + proxyPreviewClockLeadShape + "'));\n"
	}
	validate := block("IF NOT present THEN RAISE EXCEPTION 'identity oauth clock lead: replacement check missing on %', '" + quote(table) + "'; END IF;\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" VALIDATE CONSTRAINT "+proxyPreviewClockLeadShape) + "';\n")
	expand := block("IF NOT present THEN\n" +
		"IF retirement THEN\n" + add(proxyPreviewRetirementLeadShape()) +
		"ELSIF base THEN\n" + add(proxyPreviewBaseLeadShape()) +
		"ELSE RAISE EXCEPTION 'identity oauth clock lead: preview shape check missing on %', '" + quote(table) + "';\nEND IF;\n" +
		"END IF;\n")
	cutover := block("IF NOT present OR NOT validated THEN RAISE EXCEPTION 'identity oauth clock lead: replacement check not validated on %', '" + quote(table) + "'; END IF;\n" +
		"IF retirement THEN EXECUTE '" + quote("ALTER TABLE "+table+" DROP CONSTRAINT "+proxyPreviewRetirementShape) + "'; END IF;\n" +
		"IF base THEN EXECUTE '" + quote("ALTER TABLE "+table+" DROP CONSTRAINT "+proxyPreviewBaseShape) + "'; END IF;\n")
	stages := []struct{ name, sql string }{
		{"identity_oauth_proxy_preview_clock_lead_expand", lock + expand},
		{"identity_oauth_proxy_preview_clock_lead_validate", lock + validate},
		{"identity_oauth_proxy_preview_clock_lead_cutover", lock + cutover},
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

const (
	proxyPreviewBaseShape       = "proxy_preview_bindings_check2"
	proxyPreviewRetirementShape = "proxy_preview_bindings_retirement_shape"
	proxyPreviewClockLeadShape  = "proxy_preview_bindings_clock_lead_shape"
	// proxyPreviewClockLeadMarker prefixes the comment binding the
	// replacement to this migration. The expression digest that follows is
	// for diagnosis only; ownership is read from the marker alone.
	proxyPreviewClockLeadMarker = "identity.oauth.proxy-preview-clock-lead.v1:"
)

// proxyPreviewBaseLeadShape is the base open/settled shape with the lead on
// settled_at>=issued_at.
func proxyPreviewBaseLeadShape() string {
	return `(version=1 AND proof_ciphertext IS NOT NULL AND settled_at IS NULL)
 OR (version=2 AND proof_ciphertext IS NULL AND settled_at IS NOT NULL AND settled_at+` + rpClockLeadInterval + `>=issued_at)`
}

// proxyPreviewRetirementLeadShape is proxyRetiredPreviewShape with the lead on
// settled_at>=issued_at and retired_at>=issued_at. settled_at<=retired_at
// orders two preview stamps and keeps no lead.
func proxyPreviewRetirementLeadShape() string {
	shape := strings.ReplaceAll(proxyRetiredPreviewShape, "settled_at>=issued_at", "settled_at+"+rpClockLeadInterval+">=issued_at")
	return strings.ReplaceAll(shape, "retired_at>=issued_at", "retired_at+"+rpClockLeadInterval+">=issued_at")
}
