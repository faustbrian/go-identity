package postgres

import (
	"context"
	"math"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// OAuthMFAIssuanceMigrationSource adds the four MFA completion issuance
// purposes (identity.mfa.totp-verify, otp-verify, recovery-use and
// security-key-assert-verify) to the sole installed session_issuances purpose
// constraint, which must already admit identity.oauth.callback. An OAuth-only
// graph never installs the native MFA issuance history, so its OAuth MFA
// completions would otherwise fail the purpose CHECK at session issue. The
// predecessor's predicate is preserved verbatim and extended under a new name;
// no row or old migration is rewritten. Install it after every other issuance
// purpose expansion: older fixed expansions then fail on the renamed
// constraint instead of silently dropping the MFA purposes.
// Zero-downtime stages: expansion adds the superset NOT VALID beside the
// predecessor (new purposes stay refused until cutover), validation scans rows
// in its own transaction, and cutover drops the predecessor. Each runs under a
// 2s lock timeout; there is no destructive down migration.
// RequireOAuthMFAIssuanceSchema refuses startup until the purposes are live.
//
// Deprecated: its cutover drops whichever single other purpose constraint
// exists, so an expansion that replaces the predecessor between expand and
// cutover loses its purposes. Use OAuthMFAIssuanceV2MigrationSource, whose
// cutover drops only the predecessor its expansion recorded. These steps stay
// unchanged for databases that already applied them.
type OAuthMFAIssuanceMigrationSource struct {
	Schema                                     string
	Version, ValidationVersion, CutoverVersion migrations.Version
}

// Load returns the three stages without IO. Invalid scope, versions, nil
// contexts and cancellation produce no work.
func (s OAuthMFAIssuanceMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.ValidationVersion <= s.Version || s.CutoverVersion <= s.ValidationVersion || s.CutoverVersion > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "session_oauth_mfa_issuance_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	replace := strings.NewReplacer("@schema@", pgx.Identifier{s.Schema}.Sanitize(), "@schema_name@", s.Schema)
	var result []migrations.Migration
	for _, stage := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, "identity_session_oauth_mfa_issuance_expand", oauthMFAIssuanceExpandSQL},
		{s.ValidationVersion, "identity_session_oauth_mfa_issuance_validate", oauthMFAIssuanceValidateSQL},
		{s.CutoverVersion, "identity_session_oauth_mfa_issuance_cutover", oauthMFAIssuanceCutoverSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, replace.Replace(stage.sql), "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		result = append(result, step)
	}
	return result, nil
}

// Count every purpose constraint first: a second, invalid or unvalidated one
// must not hide. The exclusive lock keeps the predecessor stable between
// reading it and adding the superset beside it.
const oauthMFAIssuanceExpandSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.session_issuances IN ACCESS EXCLUSIVE MODE;
DO $identity_oauth_mfa_issuance$
DECLARE purpose_count bigint; prior text; predicate text;
BEGIN
 SELECT count(*), min(c.conname::text) INTO purpose_count, prior FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass AND c.contype='c' AND c.conname LIKE 'session\_issuances\_purpose%';
 IF purpose_count<>1 OR prior='session_issuances_purpose_oauth_mfa_v1' THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session oauth MFA issuance predecessor missing, ambiguous or already expanded';
 END IF;
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO predicate FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='purpose' AND NOT a.attisdropped
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass AND c.conname=prior AND c.contype='c' AND c.convalidated AND a.attnum=ANY(c.conkey);
 IF predicate IS NULL OR pg_catalog.strpos(predicate,'identity.oauth.callback')=0 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session oauth MFA issuance requires the OAuth signin issuance history';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.session_issuances ADD CONSTRAINT session_issuances_purpose_oauth_mfa_v1 CHECK ((%s) OR purpose IN (%L,%L,%L,%L)) NOT VALID','@schema_name@',predicate,
  'identity.mfa.totp-verify','identity.mfa.otp-verify','identity.mfa.recovery-use','identity.mfa.security-key-assert-verify');
END
$identity_oauth_mfa_issuance$;
`

// SHARE UPDATE EXCLUSIVE keeps the superset stable during the scan without
// blocking ordinary reads and writes.
const oauthMFAIssuanceValidateSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.session_issuances IN SHARE UPDATE EXCLUSIVE MODE;
ALTER TABLE @schema@.session_issuances VALIDATE CONSTRAINT session_issuances_purpose_oauth_mfa_v1;
`

// Cutover drops the sole other purpose constraint once the validated superset
// stands beside it; anything else is refused unchanged.
const oauthMFAIssuanceCutoverSQL = `SET LOCAL lock_timeout='2s';
SET LOCAL search_path=pg_catalog;
LOCK TABLE @schema@.session_issuances IN ACCESS EXCLUSIVE MODE;
DO $identity_oauth_mfa_issuance_cutover$
DECLARE purpose_count bigint; prior text; superset boolean;
BEGIN
 SELECT count(*), min(c.conname::text) INTO purpose_count, prior FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass AND c.contype='c' AND c.conname LIKE 'session\_issuances\_purpose%' AND c.conname<>'session_issuances_purpose_oauth_mfa_v1';
 SELECT bool_and(c.convalidated) INTO superset FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='@schema@.session_issuances'::pg_catalog.regclass AND c.contype='c' AND c.conname='session_issuances_purpose_oauth_mfa_v1';
 IF purpose_count<>1 OR superset IS NOT TRUE THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='session oauth MFA issuance cutover requires the validated superset and one predecessor';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE %I.session_issuances DROP CONSTRAINT %I','@schema_name@',prior);
END
$identity_oauth_mfa_issuance_cutover$;
`

// oauthMFAIssuancePurposes are the purposes an OAuth MFA completion issues a
// session under, beside the OAuth signin's own.
var oauthMFAIssuancePurposes = []string{"identity.oauth.callback", "identity.mfa.totp-verify", "identity.mfa.otp-verify", "identity.mfa.recovery-use", "identity.mfa.security-key-assert-verify"}

// RequireOAuthMFAIssuanceSchema is the startup readiness check for OAuth MFA
// session issuance: the sole installed session_issuances purpose constraint
// must be validated, have exactly the shape the issuance histories install (a
// disjunction of purpose equalities and purpose = ANY (ARRAY[...]) lists) and
// admit the OAuth signin purpose and all four MFA completion purposes. It
// fails closed: any other shape, such as a negation or a conjunction, is
// refused even when it names every purpose. Anything else, including an
// expansion that has not reached cutover, is schema-incompatible
// (ForbiddenError). A failed read is UnavailableError, or the caller's cause.
// It reads catalog metadata only, through the borrowed pool within the
// caller's deadline.
func RequireOAuthMFAIssuanceSchema(ctx context.Context, pool *database.Pool, schema string) error {
	if ctx == nil || pool == nil || !validSchema(schema) {
		return identity.InvalidInputError{Field: "session_oauth_mfa_issuance_schema"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	rows, err := pool.Raw().Query(bounded, `SELECT c.convalidated,pg_catalog.pg_get_constraintdef(c.oid)
 FROM pg_catalog.pg_constraint c WHERE c.conrelid=($1||'.session_issuances')::pg_catalog.regclass AND c.contype='c' AND c.conname LIKE 'session\_issuances\_purpose%'`, pgx.Identifier{schema}.Sanitize())
	if err != nil {
		return oauthMFAIssuanceReadFailure(ctx)
	}
	var definitions []string
	ready := true
	for rows.Next() {
		var validated bool
		var definition string
		if err := rows.Scan(&validated, &definition); err != nil {
			rows.Close()
			return oauthMFAIssuanceReadFailure(ctx)
		}
		ready = ready && validated
		definitions = append(definitions, definition)
	}
	rows.Close()
	if rows.Err() != nil {
		return oauthMFAIssuanceReadFailure(ctx)
	}
	if !ready || len(definitions) != 1 {
		return identity.ForbiddenError{}
	}
	admitted, ok := ParseCheckValueSet(definitions[0], "purpose")
	if !ok {
		return identity.ForbiddenError{}
	}
	for _, purpose := range oauthMFAIssuancePurposes {
		if _, found := admitted[purpose]; !found {
			return identity.ForbiddenError{}
		}
	}
	return nil
}

func oauthMFAIssuanceReadFailure(ctx context.Context) error {
	if cause := identity.CallerCause(ctx); cause != nil {
		return cause
	}
	return identity.UnavailableError{}
}

// ParseCheckValueSet reads the set of values a text CHECK constraint admits
// for column, failing closed. It accepts only pg_get_constraintdef's
// rendering of a disjunction of column = 'x'::text and
// column = ANY (ARRAY['x'::text, ...]) terms, with any parenthesization, as
// the identity migration histories install them, and returns the admitted
// values with ok. Every other shape (AND, NOT, <>, IS, other columns, casts,
// collations, NOT VALID) returns ok false, even when it names every value,
// so readiness checks built on it cannot be satisfied by an exclusion. column
// must be a plain lower-case identifier.
func ParseCheckValueSet(definition, column string) (map[string]struct{}, bool) {
	if !plainColumn(column) {
		return nil, false
	}
	rest, found := strings.CutPrefix(definition, "CHECK ")
	if !found {
		return nil, false
	}
	lexemes, ok := purposeCheckLexemes(rest)
	if !ok {
		return nil, false
	}
	p := purposeCheckParser{lexemes: lexemes, column: column, admitted: map[string]struct{}{}}
	if !p.disjunction() || p.at != len(p.lexemes) {
		return nil, false
	}
	return p.admitted, true
}

// purposeCheckLexemes splits the rendering into punctuation, words and
// literals; a literal keeps its leading quote and decodes doubled quotes.
func purposeCheckLexemes(s string) ([]string, bool) {
	var lexemes []string
	for i := 0; i < len(s); {
		switch c := s[i]; {
		case c == ' ':
			i++
		case strings.IndexByte("()[],=", c) >= 0:
			lexemes = append(lexemes, string(c))
			i++
		case c == ':' && strings.HasPrefix(s[i:], "::text"):
			lexemes = append(lexemes, "::text")
			i += len("::text")
		case c == '\'':
			var value strings.Builder
			i++
			for {
				if i >= len(s) {
					return nil, false
				}
				if s[i] == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						value.WriteByte('\'')
						i += 2
						continue
					}
					i++
					break
				}
				value.WriteByte(s[i])
				i++
			}
			lexemes = append(lexemes, "'"+value.String())
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			j := i
			for j < len(s) && (s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] == '_') {
				j++
			}
			lexemes = append(lexemes, s[i:j])
			i = j
		default:
			return nil, false
		}
	}
	return lexemes, true
}

type purposeCheckParser struct {
	lexemes  []string
	column   string
	at       int
	admitted map[string]struct{}
}

func plainColumn(column string) bool {
	if column == "" || column[0] < 'a' || column[0] > 'z' {
		return false
	}
	for i := 0; i < len(column); i++ {
		if c := column[i]; (c < 'a' || c > 'z') && c != '_' {
			return false
		}
	}
	return true
}

func (p *purposeCheckParser) accept(lexeme string) bool {
	if p.at < len(p.lexemes) && p.lexemes[p.at] == lexeme {
		p.at++
		return true
	}
	return false
}

func (p *purposeCheckParser) disjunction() bool {
	if !p.term() {
		return false
	}
	for p.accept("OR") {
		if !p.term() {
			return false
		}
	}
	return true
}

func (p *purposeCheckParser) term() bool {
	if p.accept("(") {
		return p.disjunction() && p.accept(")")
	}
	if !p.accept(p.column) || !p.accept("=") {
		return false
	}
	if !p.accept("ANY") {
		return p.literal()
	}
	if !p.accept("(") || !p.accept("ARRAY") || !p.accept("[") || !p.literal() {
		return false
	}
	for p.accept(",") {
		if !p.literal() {
			return false
		}
	}
	return p.accept("]") && p.accept(")")
}

func (p *purposeCheckParser) literal() bool {
	if p.at >= len(p.lexemes) || !strings.HasPrefix(p.lexemes[p.at], "'") {
		return false
	}
	p.admitted[p.lexemes[p.at][1:]] = struct{}{}
	p.at++
	p.accept("::text")
	return true
}
