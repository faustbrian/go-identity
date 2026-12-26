package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// ProxyPreviewExpiryMigrationSource adds the terminal expired state to the
// preview binding table: version 4, whose sealed callback proof is erased
// once the binding's expiry has passed, recorded by expired_at.
//
// It extends the installed clock-lead shape check with retirement, the one
// ProxyPreviewLeadRetirementMigrationSource leaves or
// ProxyPreviewClockLeadMigrationSource gives a plain retirement shape, with
// the version-4 branch. expired_at is the preview database's time and
// expires_at the production database's, so expired_at may precede expires_at
// by up to identity.MaximumStampLead. Every other branch keeps expired_at
// NULL. A table whose clock-lead check lacks retirement is refused with
// SQLSTATE 55000: install the lead retirement schema first, so that a later
// lead retirement finds its expression already present and changes nothing.
//
// Allocate Version..Version+2 after the clock lead and the preview retirement
// stages. The three stages commit separately: expand adds expired_at and the
// replacement NOT VALID under a temporary name, validate scans without an
// ACCESS EXCLUSIVE lock, and cutover drops the clock-lead check and renames
// the replacement to its name. The replacement's comment keeps the clock-lead
// marker, so the clock-lead and lead retirement sources still own it, and
// appends this source's marker, which readiness reads. No row is rewritten,
// and each stage is safe to rerun. Every stage refuses a same-named check it
// did not add, or a clock-lead check that is not the clock lead's, with
// SQLSTATE 55000.
type ProxyPreviewExpiryMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = ProxyPreviewExpiryMigrationSource{}

const (
	// proxyPreviewExpiryShape is the replacement's name until cutover.
	proxyPreviewExpiryShape = "proxy_preview_bindings_expiry_shape"
	// ProxyPreviewExpiryMarker marks the clock-lead check that carries the
	// version-4 branch. It follows the clock-lead marker and digest in the
	// check's comment.
	ProxyPreviewExpiryMarker = "identity.oauth.proxy-preview-expiry.v1"
)

// proxyPreviewExpiryLeadShape is the retirement clock-lead shape, with
// expired_at NULL, or the expired version 4.
func proxyPreviewExpiryLeadShape() string {
	return `((` + proxyPreviewRetirementLeadShape() + `) AND expired_at IS NULL)
 OR (version=4 AND ` + proxyRetiredOriginal + ` AND proof_ciphertext IS NULL AND settled_at IS NULL
 AND expired_at IS NOT NULL AND isfinite(expired_at) AND expired_at+` + rpClockLeadInterval + `>=expires_at)`
}

// Load returns the three pure migration stages; invalid allocation or context
// returns no history.
func (s ProxyPreviewExpiryMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !rpSchemaName(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64)-2 {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_expiry_migration"}
	}
	if err := identity.CallerCause(ctx); err != nil {
		return nil, err
	}
	table := rpQuotedSchema(s.Schema) + ".proxy_preview_bindings"
	quote := func(sql string) string { return strings.ReplaceAll(sql, "'", "''") }
	relation := "pg_catalog.to_regclass('" + quote(table) + "')"
	const lock = "SET LOCAL lock_timeout = '2s';\nSET LOCAL search_path = pg_catalog;\n"
	// lead is the clock-lead check, owned by its marker, retired when it
	// holds the retirement expression, and done when it carries this
	// source's marker; temporary is the replacement before cutover.
	declare := "DECLARE lead boolean; leadOwned boolean; retired boolean; done boolean; temporary boolean; temporaryValidated boolean; temporaryOwned boolean;\nBEGIN\n" +
		"SELECT count(*)=1, coalesce(bool_and(pg_catalog.starts_with(pg_catalog.obj_description(c.oid,'pg_constraint'),'" + proxyPreviewClockLeadMarker + "')),false), coalesce(bool_and(c.convalidated AND pg_catalog.pg_get_expr(c.conbin,c.conrelid) LIKE '%retired_at%'),false), coalesce(bool_and(c.convalidated AND pg_catalog.strpos(pg_catalog.obj_description(c.oid,'pg_constraint'),'" + ProxyPreviewExpiryMarker + "')>0),false) INTO lead, leadOwned, retired, done FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.conname='" + proxyPreviewClockLeadShape + "';\n" +
		"SELECT count(*)=1, coalesce(bool_and(c.convalidated),false), coalesce(bool_and(pg_catalog.starts_with(pg_catalog.obj_description(c.oid,'pg_constraint'),'" + ProxyPreviewExpiryMarker + "')),false) INTO temporary, temporaryValidated, temporaryOwned FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.contype='c' AND c.conname='" + proxyPreviewExpiryShape + "';\n" +
		"IF lead AND NOT leadOwned THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE=pg_catalog.format('identity oauth preview expiry: %s on %s is not the clock-lead check', '" + proxyPreviewClockLeadShape + "', '" + quote(table) + "'); END IF;\n" +
		"IF temporary AND NOT temporaryOwned THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE=pg_catalog.format('identity oauth preview expiry: %s on %s is not the check this migration installed', '" + proxyPreviewExpiryShape + "', '" + quote(table) + "'); END IF;\n" +
		"IF NOT done AND NOT temporary AND (NOT lead OR NOT retired) THEN RAISE EXCEPTION USING ERRCODE='55000', MESSAGE=pg_catalog.format('identity oauth preview expiry: %s needs the clock-lead check with retirement; install the lead retirement schema first', '" + quote(table) + "'); END IF;\n"
	block := func(body string) string {
		return "DO $identity_preview_expiry$\n" + declare + body + "END\n$identity_preview_expiry$;\n"
	}
	digest := func(name string) string {
		return "(SELECT pg_catalog.md5(pg_catalog.pg_get_expr(c.conbin,c.conrelid)) FROM pg_catalog.pg_constraint c WHERE c.conrelid=" + relation + " AND c.conname='" + name + "')"
	}
	expand := block("IF NOT done AND NOT temporary THEN\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" ADD COLUMN IF NOT EXISTS expired_at timestamptz") + "';\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" ADD CONSTRAINT "+proxyPreviewExpiryShape+" CHECK("+proxyPreviewExpiryLeadShape()+") NOT VALID") + "';\n" +
		"EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT " + proxyPreviewExpiryShape + " ON " + quote(table) + " IS %L', '" + ProxyPreviewExpiryMarker + ":' || " + digest(proxyPreviewExpiryShape) + ");\n" +
		"END IF;\n")
	validate := block("IF NOT done THEN\n" +
		"IF NOT temporary THEN RAISE EXCEPTION 'identity oauth preview expiry: replacement check missing on %', '" + quote(table) + "'; END IF;\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" VALIDATE CONSTRAINT "+proxyPreviewExpiryShape) + "';\n" +
		"END IF;\n")
	cutover := block("IF NOT done THEN\n" +
		"IF NOT temporary OR NOT temporaryValidated THEN RAISE EXCEPTION 'identity oauth preview expiry: replacement check not validated on %', '" + quote(table) + "'; END IF;\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" DROP CONSTRAINT "+proxyPreviewClockLeadShape) + "';\n" +
		"EXECUTE '" + quote("ALTER TABLE "+table+" RENAME CONSTRAINT "+proxyPreviewExpiryShape+" TO "+proxyPreviewClockLeadShape) + "';\n" +
		"EXECUTE pg_catalog.format('COMMENT ON CONSTRAINT " + proxyPreviewClockLeadShape + " ON " + quote(table) + " IS %L', '" + proxyPreviewClockLeadMarker + "' || " + digest(proxyPreviewClockLeadShape) + " || ' " + ProxyPreviewExpiryMarker + "');\n" +
		"END IF;\n")
	stages := []struct{ name, sql string }{
		{"identity_oauth_proxy_preview_expiry_expand", lock + expand},
		{"identity_oauth_proxy_preview_expiry_validate", lock + validate},
		{"identity_oauth_proxy_preview_expiry_cutover", lock + cutover},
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

// ProxyPreviewExpiryStorageSQL reports, for the schema in $1, whether the
// binding table's validated clock-lead check carries the expired branch.
const ProxyPreviewExpiryStorageSQL = `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint c
 WHERE c.conrelid=pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.proxy_preview_bindings')
 AND c.contype='c' AND c.convalidated AND c.conname='` + proxyPreviewClockLeadShape + `'
 AND pg_catalog.starts_with(pg_catalog.obj_description(c.oid,'pg_constraint'),'` + proxyPreviewClockLeadMarker + `')
 AND pg_catalog.strpos(pg_catalog.obj_description(c.oid,'pg_constraint'),'` + ProxyPreviewExpiryMarker + `')>0)
 AND EXISTS (SELECT 1 FROM pg_catalog.pg_attribute a
 WHERE a.attrelid=pg_catalog.to_regclass(pg_catalog.quote_ident($1)||'.proxy_preview_bindings')
 AND a.attname='expired_at' AND a.attnum>0 AND NOT a.attisdropped)`
