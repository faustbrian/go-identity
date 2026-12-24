package mfapostgres

import (
	"context"
	"math"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// OAuthContinuationMigrationSource appends the identity/oauth signin
// continuation origin (identity.oauth.callback). Base must contain the
// complete, ordered native continuation history. At execution time the sole
// installed origin constraint is selected, whichever earlier expansions
// produced it, and its predicate is extended in place under the same name, so
// every installed purpose is retained. Allocate both versions permanently
// after Base and install both before selecting OAuth MFA. Install it after
// every other continuation origin expansion; the phone-OTP expansion refuses
// to follow it. Expansion replaces the CHECK NOT VALID under a 5s lock
// timeout; validation scans retained rows in its separate transaction.
// Neither step rewrites or backfills rows. No down migration is provided.
type OAuthContinuationMigrationSource struct {
	Base                       migrations.Source
	Version, ValidationVersion migrations.Version
}

// Load is pure and copies forward-only history. A Base without the
// continuation table, or one that already contains this expansion, fails
// closed. It preserves cancellation and Base errors and owns no runner or IO.
func (s OAuthContinuationMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.ValidationVersion <= s.Version || s.ValidationVersion > migrations.Version(math.MaxInt64) {
		return nil, invalidAuthority()
	}
	history, err := (ContinuationMigrationSource{Base: s.Base, Version: s.Version}).Load(ctx)
	if err != nil {
		return nil, err
	}
	history = history[:len(history)-1]
	table := false
	for _, step := range history {
		switch step.Name() {
		case "identity_mfa_continuations":
			table = true
		case "identity_mfa_oauth_continuations_expand", "identity_mfa_oauth_continuations_validate":
			return nil, invalidAuthority()
		}
	}
	if !table {
		return nil, invalidAuthority()
	}
	for _, stage := range []struct {
		version migrations.Version
		name    string
		sql     string
	}{
		{s.Version, "identity_mfa_oauth_continuations_expand", oauthContinuationExpansionSQL},
		{s.ValidationVersion, "identity_mfa_oauth_continuations_validate", oauthContinuationValidationSQL},
	} {
		step, err := migrations.NewMigration(stage.version, stage.name, migrations.TransactionModeDefault, stage.sql, "")
		if err != nil {
			return nil, identity.UnavailableError{}
		}
		history = append(history, step)
	}
	return history, nil
}

// Count every known name before checking the chosen guard's shape, so a
// second, invalid or unvalidated known guard cannot hide behind the filter.
const oauthContinuationSelectSQL = `
 SELECT count(*), min(c.conname::text) INTO predecessor_count, previous_constraint
 FROM pg_catalog.pg_constraint c
 WHERE c.conrelid='identity_mfa.continuations'::pg_catalog.regclass
 AND c.conname IN ('continuations_origin_purpose_check','continuations_origin_purpose_v2','continuations_origin_purpose_username_v1','continuations_origin_purpose_phone_v1','continuations_origin_purpose_passkey_v1','continuations_origin_purpose_phone_otp_v1');
 IF predecessor_count<>1 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='mfa oauth continuation predecessor constraint missing or ambiguous';
 END IF;
`

// The exclusive metadata lock keeps the validated predecessor stable between
// reading its predicate and replacing it under the same name.
const oauthContinuationExpansionSQL = `SET LOCAL lock_timeout = '5s';
LOCK TABLE identity_mfa.continuations IN ACCESS EXCLUSIVE MODE;
DO $identity_mfa_oauth$
DECLARE
 predecessor_count bigint;
 previous_constraint text;
 previous_predicate text;
BEGIN` + oauthContinuationSelectSQL + `
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='origin_purpose' AND NOT a.attisdropped
 WHERE c.conrelid='identity_mfa.continuations'::pg_catalog.regclass
 AND c.conname=previous_constraint AND c.contype='c' AND c.convalidated
 AND c.conkey=ARRAY[a.attnum];
 IF previous_predicate IS NULL OR pg_catalog.strpos(previous_predicate,pg_catalog.quote_literal('identity.oauth.callback'))<>0 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='mfa oauth continuation predecessor constraint mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE identity_mfa.continuations DROP CONSTRAINT %I, ADD CONSTRAINT %I CHECK ((%s) OR origin_purpose=%L) NOT VALID',previous_constraint,previous_constraint,previous_predicate,'identity.oauth.callback');
END
$identity_mfa_oauth$;
`

// SHARE UPDATE EXCLUSIVE prevents a concurrent replacement between selection
// and validation without blocking normal writes during the scan.
const oauthContinuationValidationSQL = `SET LOCAL lock_timeout = '5s';
LOCK TABLE identity_mfa.continuations IN SHARE UPDATE EXCLUSIVE MODE;
DO $identity_mfa_oauth_validate$
DECLARE
 predecessor_count bigint;
 previous_constraint text;
 previous_predicate text;
BEGIN` + oauthContinuationSelectSQL + `
 SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) INTO previous_predicate
 FROM pg_catalog.pg_constraint c
 JOIN pg_catalog.pg_attribute a ON a.attrelid=c.conrelid AND a.attname='origin_purpose' AND NOT a.attisdropped
 WHERE c.conrelid='identity_mfa.continuations'::pg_catalog.regclass
 AND c.conname=previous_constraint AND c.contype='c'
 AND c.conkey=ARRAY[a.attnum];
 IF previous_predicate IS NULL OR pg_catalog.strpos(previous_predicate,pg_catalog.quote_literal('identity.oauth.callback'))=0 THEN
  RAISE EXCEPTION USING ERRCODE='55000', MESSAGE='mfa oauth continuation validation constraint mismatch';
 END IF;
 EXECUTE pg_catalog.format('ALTER TABLE identity_mfa.continuations VALIDATE CONSTRAINT %I',previous_constraint);
END
$identity_mfa_oauth_validate$;
`
