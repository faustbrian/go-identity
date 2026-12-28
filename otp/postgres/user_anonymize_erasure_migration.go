package postgres

import (
	"context"
	"math"
	"strings"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

// UserAnonymizeErasureMigrationSource installs the identity/otp anonymization
// erasure: the kernel-authorized erasure ledger, the consumer's signed
// acknowledgement checkpoint, and the one narrow transition each existing
// guard gains. Allocate Version after the challenge, lockout, issuance and
// consuming migrations of this schema and the identity user-anonymization cascade
// migration. The step refuses to run unless guard_challenge, guard_lockout,
// guard_issuance_family and guard_original_custody still hold exactly their original definitions, so a
// different or reordered history fails instead of being overwritten; after it,
// VerifyUserAnonymizeErasureSchema accepts only the replaced definitions.
//
// The change is additive and online. The first step adds tables, a bare
// nullable column with its check NOT VALID, and replaced trigger functions,
// with lock_timeout bounding acquisition and no table scan under the lock;
// the second step, at Version+1, validates the check under SHARE UPDATE
// EXCLUSIVE. Nothing is backfilled.
// Older binaries never take the new transitions and keep working.
type UserAnonymizeErasureMigrationSource struct {
	Schema  string
	Version migrations.Version
}

var _ migrations.Source = UserAnonymizeErasureMigrationSource{}

// Load constructs one transactional, forward-only migration without I/O.
func (s UserAnonymizeErasureMigrationSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if ctx == nil || !validSchema(s.Schema) || s.Version == 0 || s.Version > migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "otp_user_anonymize_erasure_migration"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sql, err := userAnonymizeErasureSQL(pgx.Identifier{s.Schema}.Sanitize())
	if err != nil {
		return nil, err
	}
	if s.Version == migrations.Version(math.MaxInt64) {
		return nil, identity.InvalidInputError{Field: "otp_user_anonymize_erasure_migration"}
	}
	m, err := migrations.NewMigration(s.Version, "identity_otp_user_anonymize_erasure", migrations.TransactionModeDefault, sql, "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	// The anonymized_at check is added NOT VALID above, so installing never
	// scans challenges under ACCESS EXCLUSIVE; this step validates it under
	// SHARE UPDATE EXCLUSIVE, which ordinary OTP writes do not wait for.
	validate, err := migrations.NewMigration(s.Version+1, "identity_otp_user_anonymize_erasure_validate", migrations.TransactionModeDefault,
		"SET LOCAL lock_timeout='5s';\nALTER TABLE "+pgx.Identifier{s.Schema}.Sanitize()+".challenges VALIDATE CONSTRAINT otp_challenge_anonymized_v1;\n", "")
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return []migrations.Migration{m, validate}, nil
}

// guardBody returns the exact plpgsql body of one guard function in an
// installed history, as pg_proc.prosrc stores it.
func guardBody(history, function string) (string, error) {
	start := "FUNCTION @schema@." + function + "() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$"
	i := strings.Index(history, start)
	if i < 0 {
		return "", identity.UnavailableError{}
	}
	rest := history[i+len(start):]
	j := strings.Index(rest, "$guard$")
	if j < 0 {
		return "", identity.UnavailableError{}
	}
	return rest[:j], nil
}

// otpGuardDefinitions holds the original and replaced bodies, unquoted.
type otpGuardDefinitions struct {
	challenge, lockout, family, custody             string
	newChallenge, newLockout, newFamily, newCustody string
}

func userAnonymizeErasureGuards() (otpGuardDefinitions, error) {
	var d otpGuardDefinitions
	var err error
	if d.challenge, err = guardBody(challengeSchemaSQL, "guard_challenge"); err != nil {
		return d, err
	}
	if d.lockout, err = guardBody(lockoutSchemaSQL, "guard_lockout"); err != nil {
		return d, err
	}
	if d.family, err = guardBody(issuanceSchemaSQL, "guard_issuance_family"); err != nil {
		return d, err
	}
	if d.custody, err = guardBody(consumingSchemaSQL, "guard_original_custody"); err != nil {
		return d, err
	}
	custodyChange := "\n  IF OLD.state<>'issued' OR NEW.state<>'reserved' OR OLD.consumer_envelope IS NOT NULL OR NEW.consumer_envelope IS NULL THEN\n"
	if strings.Count(d.custody, custodyChange) != 1 {
		return d, identity.UnavailableError{}
	}
	d.newCustody = strings.Replace(d.custody, custodyChange, "\n  IF NOT (OLD.anonymized_at IS NULL AND NEW.anonymized_at IS NOT NULL AND NEW.consumer_envelope IS NULL AND NEW.consumer_owner IS NULL\n   AND NEW.consumer_record_requirement IS NULL AND NEW.consumer_subject_requirement IS NULL)\n  AND (OLD.state<>'issued' OR NEW.state<>'reserved' OR OLD.consumer_envelope IS NOT NULL OR NEW.consumer_envelope IS NULL) THEN\n", 1)
	deleteLine := "\n IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP custody retention required'; END IF;\n"
	if strings.Count(d.challenge, deleteLine) != 1 {
		return d, identity.UnavailableError{}
	}
	d.newChallenge = strings.Replace(d.challenge, deleteLine, deleteLine+userAnonymizeChallengeGuardSQL, 1)
	lockoutDelete := "\n IF TG_OP='DELETE' THEN RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP lockout retention required'; END IF;\n"
	if strings.Count(d.lockout, lockoutDelete) != 1 {
		return d, identity.UnavailableError{}
	}
	d.newLockout = strings.Replace(d.lockout, lockoutDelete, userAnonymizeLockoutGuardSQL, 1)
	familyChange := "\n ELSIF NEW.send_family_digest IS DISTINCT FROM OLD.send_family_digest THEN\n"
	if strings.Count(d.family, familyChange) != 1 {
		return d, identity.UnavailableError{}
	}
	d.newFamily = strings.Replace(d.family, familyChange, "\n ELSIF NEW.send_family_digest IS DISTINCT FROM OLD.send_family_digest\n  AND NOT (NEW.send_family_digest IS NULL AND OLD.anonymized_at IS NULL AND NEW.anonymized_at IS NOT NULL) THEN\n", 1)
	return d, nil
}

// The anonymization transition: a terminal challenge of a subject the erasure
// ledger names gets fresh random code and scope digests, a null send family
// digest, anonymized_at and version+1, and nothing else changes. Once
// anonymized, the row is immutable; an insert can never be anonymized.
const userAnonymizeChallengeGuardSQL = ` IF TG_OP='INSERT' AND NEW.anonymized_at IS NOT NULL THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP initial custody conflict';
 END IF;
 IF TG_OP='UPDATE' AND OLD.anonymized_at IS NOT NULL THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP anonymized custody is immutable';
 END IF;
 IF TG_OP='UPDATE' AND NEW.anonymized_at IS NOT NULL THEN
  IF OLD.state IN('issued','reserved') OR NEW.state IS DISTINCT FROM OLD.state OR NEW.version<>OLD.version+1
   OR NEW.code_digest=OLD.code_digest OR NEW.scope_digest=OLD.scope_digest OR NEW.send_family_digest IS NOT NULL
   OR NEW.consumer_envelope IS NOT NULL OR NEW.consumer_owner IS NOT NULL OR NEW.consumer_record_requirement IS NOT NULL OR NEW.consumer_subject_requirement IS NOT NULL
   OR (pg_catalog.to_jsonb(NEW) OPERATOR(pg_catalog.-) ARRAY['code_digest','scope_digest','send_family_digest','version','anonymized_at','consumer_envelope','consumer_owner','consumer_record_requirement','consumer_subject_requirement'])
      IS DISTINCT FROM (pg_catalog.to_jsonb(OLD) OPERATOR(pg_catalog.-) ARRAY['code_digest','scope_digest','send_family_digest','version','anonymized_at','consumer_envelope','consumer_owner','consumer_record_requirement','consumer_subject_requirement'])
   OR NOT EXISTS(SELECT 1 FROM @schema@.user_anonymize_erasures e WHERE e.tenant_id=NEW.tenant_id AND e.subject_id=NEW.subject_id) THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP anonymization transition conflict';
  END IF;
  RETURN NEW;
 END IF;
`

// Only a subject-scope lockout whose digest the erasure ledger names may be
// deleted, at most once per ledger row; every other lockout stays
// retention-required. The database cannot recompute the lockout HMAC, so the
// binding of that digest to the ledger's subject lives in Go
// (AnonymizedOTPCompletion derives it from the deployment lockout key); the
// ledger digest is trusted input from that owner.
const userAnonymizeLockoutGuardSQL = `
 IF TG_OP='DELETE' THEN
  IF OLD.kind='subject' AND EXISTS(SELECT 1 FROM @schema@.user_anonymize_erasures e
   WHERE e.tenant_id=OLD.tenant_id AND e.subject_lockout_digest=OLD.scope_digest) THEN
   INSERT INTO @schema@.user_anonymize_lockout_deletions(tenant_id,cascade_id,generation,scope_digest)
    SELECT e.tenant_id,e.cascade_id,e.generation,OLD.scope_digest FROM @schema@.user_anonymize_erasures e
    WHERE e.tenant_id=OLD.tenant_id AND e.subject_lockout_digest=OLD.scope_digest;
   RETURN OLD;
  END IF;
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP lockout retention required';
 END IF;
`

func userAnonymizeErasureSQL(quoted string) (string, error) {
	d, err := userAnonymizeErasureGuards()
	if err != nil {
		return "", err
	}
	q := func(s string) string { return strings.ReplaceAll(s, "@schema@", quoted) }
	var b strings.Builder
	b.WriteString("SET LOCAL lock_timeout='2s';\n")
	b.WriteString("LOCK TABLE " + quoted + ".challenges, " + quoted + ".lockouts IN SHARE ROW EXCLUSIVE MODE;\n")
	// Refuse any history whose guards are not exactly the originals.
	b.WriteString("DO $check$ BEGIN\n IF ")
	checks := []string{}
	for _, f := range []struct{ name, body string }{{"guard_challenge", d.challenge}, {"guard_lockout", d.lockout}, {"guard_issuance_family", d.family}, {"guard_original_custody", d.custody}} {
		checks = append(checks, "NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p WHERE p.oid=pg_catalog.to_regprocedure('"+strings.ReplaceAll(quoted, "'", "''")+"."+f.name+"()') AND p.prosrc=$body$"+q(f.body)+"$body$)")
	}
	b.WriteString(strings.Join(checks, "\n OR "))
	b.WriteString(" THEN\n  RAISE EXCEPTION 'otp guards are not the original definitions' USING ERRCODE='55000';\n END IF;\nEND $check$;\n")
	b.WriteString(q(userAnonymizeErasureTablesSQL))
	for _, f := range []struct{ name, body string }{{"guard_challenge", d.newChallenge}, {"guard_lockout", d.newLockout}, {"guard_issuance_family", d.newFamily}, {"guard_original_custody", d.newCustody}} {
		b.WriteString("CREATE OR REPLACE FUNCTION " + quoted + "." + f.name + "() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$" + q(f.body) + "$guard$;\n")
	}
	return b.String(), nil
}

// The ledger row is the in-database authorization for both transitions. Its
// insert requires the kernel's pending cascade for exactly this tenant, user
// and generation with identity/otp in its frozen consumer manifest.
const userAnonymizeErasureTablesSQL = `CREATE TABLE @schema@.user_anonymize_erasures(
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 subject_id identity.directory_id NOT NULL,
 subject_lockout_digest bytea NOT NULL CHECK(octet_length(subject_lockout_digest)=32 AND subject_lockout_digest<>decode(repeat('00',32),'hex')),
 erased_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 UNIQUE(tenant_id,subject_lockout_digest,cascade_id),
 FOREIGN KEY(tenant_id,cascade_id,generation) REFERENCES identity.user_anonymize_cascades(tenant_id,cascade_id,generation)
);
CREATE INDEX otp_user_anonymize_erasure_subject ON @schema@.user_anonymize_erasures(tenant_id,subject_id);
CREATE FUNCTION @schema@.guard_user_anonymize_erasure() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP anonymization erasure is immutable';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM identity.user_anonymize_cascades c JOIN identity.user_anonymize_consumers m USING(tenant_id,cascade_id,generation)
  WHERE c.tenant_id=NEW.tenant_id AND c.cascade_id=NEW.cascade_id AND c.generation=NEW.generation
  AND c.user_id=NEW.subject_id AND c.state='pending' AND m.consumer_id='identity/otp') THEN
  RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP anonymization erasure lacks a pending cascade';
 END IF;
 RETURN NEW;
END
$guard$;
CREATE TRIGGER otp_user_anonymize_erasure_guard BEFORE INSERT OR UPDATE OR DELETE ON @schema@.user_anonymize_erasures
 FOR EACH ROW EXECUTE FUNCTION @schema@.guard_user_anonymize_erasure();
CREATE TRIGGER otp_user_anonymize_erasure_no_truncate BEFORE TRUNCATE ON @schema@.user_anonymize_erasures
 FOR EACH STATEMENT EXECUTE FUNCTION @schema@.guard_user_anonymize_erasure();
CREATE TABLE @schema@.user_anonymize_lockout_deletions(
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL,
 generation identity.version NOT NULL,
 scope_digest bytea NOT NULL CHECK(octet_length(scope_digest)=32),
 deleted_at timestamptz NOT NULL DEFAULT pg_catalog.clock_timestamp(),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation) REFERENCES @schema@.user_anonymize_erasures(tenant_id,cascade_id,generation)
);
CREATE TRIGGER otp_user_anonymize_lockout_deletion_guard BEFORE UPDATE OR DELETE ON @schema@.user_anonymize_lockout_deletions
 FOR EACH ROW EXECUTE FUNCTION @schema@.guard_user_anonymize_erasure();
CREATE TRIGGER otp_user_anonymize_lockout_deletion_no_truncate BEFORE TRUNCATE ON @schema@.user_anonymize_lockout_deletions
 FOR EACH STATEMENT EXECUTE FUNCTION @schema@.guard_user_anonymize_erasure();
ALTER TABLE @schema@.challenges ADD COLUMN anonymized_at timestamptz;
ALTER TABLE @schema@.challenges ADD CONSTRAINT otp_challenge_anonymized_v1
 CHECK(anonymized_at IS NULL OR (isfinite(anonymized_at) AND state NOT IN('issued','reserved'))) NOT VALID;
CREATE TABLE @schema@.user_anonymize_acknowledgements(
 tenant_id identity.directory_id NOT NULL,
 cascade_id text COLLATE "C" NOT NULL CHECK(cascade_id ~ '^[A-Za-z0-9_-]{22}$'),
 generation identity.version NOT NULL,
 consumer_id text COLLATE "C" NOT NULL DEFAULT 'identity/otp' CHECK(consumer_id='identity/otp'),
 occurred_at timestamptz NOT NULL CHECK(isfinite(occurred_at)),
 key_version bigint NOT NULL CHECK(key_version BETWEEN 1 AND 4294967295),
 acknowledgement bytea NOT NULL CHECK(octet_length(acknowledgement) BETWEEN 1 AND 1024),
 PRIMARY KEY(tenant_id,cascade_id,generation),
 FOREIGN KEY(tenant_id,cascade_id,generation,consumer_id) REFERENCES identity.user_anonymize_consumers(tenant_id,cascade_id,generation,consumer_id)
);
CREATE FUNCTION @schema@.keep_user_anonymize_acknowledgement() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='OTP anonymization acknowledgement is immutable';
END
$guard$;
CREATE TRIGGER otp_user_anonymize_acknowledgement_guard BEFORE UPDATE OR DELETE ON @schema@.user_anonymize_acknowledgements
 FOR EACH ROW EXECUTE FUNCTION @schema@.keep_user_anonymize_acknowledgement();
`

// VerifyUserAnonymizeErasureSchema reports whether the schema holds exactly
// the replaced guard definitions this migration installs, so readiness never
// accepts a history where a re-run or older migration restored the originals.
// Where the delivery origins table exists it requires the
// UserAnonymizeOriginErasureMigrationSource definitions instead.
// It reads only the catalog and takes no locks.
func VerifyUserAnonymizeErasureSchema(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, schema string,
) error {
	if ctx == nil || q == nil || !validSchema(schema) {
		return ErrInvalidCommand
	}
	d, err := userAnonymizeErasureGuards()
	if err != nil {
		return err
	}
	quoted := pgx.Identifier{schema}.Sanitize()
	expand := func(s string) string { return strings.ReplaceAll(s, "@schema@", quoted) }
	var origins bool
	if err := q.QueryRow(ctx, `SELECT pg_catalog.to_regclass($1) IS NOT NULL`, quoted+".user_anonymize_delivery_origins").Scan(&origins); err != nil {
		return challengeFailure(ctx)
	}
	if origins {
		// Delivery origins link subject-less challenges to their user, so
		// the erasure must also reach those: require the origin erasure.
		o, err := userAnonymizeOriginErasureGuards()
		if err != nil {
			return err
		}
		d.newChallenge = o.newChallenge
		var ok bool
		err = q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE l.lanname='plpgsql' AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog'] AND p.oid=pg_catalog.to_regprocedure($1) AND p.prosrc=$2)
 AND (SELECT count(*) FROM pg_catalog.pg_trigger t WHERE t.tgrelid=pg_catalog.to_regclass($3) AND t.tgname IN('otp_delivery_origin_immutable','otp_delivery_origin_no_truncate')
  AND t.tgfoid=pg_catalog.to_regprocedure($1) AND NOT t.tgisinternal AND t.tgenabled IN('O','A'))=2`,
			quoted+".guard_delivery_origin()", expand(o.newOrigin), quoted+".user_anonymize_delivery_origins").Scan(&ok)
		if err != nil {
			return challengeFailure(ctx)
		}
		if !ok {
			return ErrUnavailable
		}
	}
	var ok bool
	err = q.QueryRow(ctx, `SELECT count(*)=4 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE l.lanname='plpgsql' AND NOT p.prosecdef AND p.proconfig=ARRAY['search_path=pg_catalog']
 AND ((p.oid=pg_catalog.to_regprocedure($1) AND p.prosrc=$5) OR (p.oid=pg_catalog.to_regprocedure($2) AND p.prosrc=$6)
  OR (p.oid=pg_catalog.to_regprocedure($3) AND p.prosrc=$7) OR (p.oid=pg_catalog.to_regprocedure($4) AND p.prosrc=$8))`,
		quoted+".guard_challenge()", quoted+".guard_lockout()", quoted+".guard_issuance_family()", quoted+".guard_original_custody()",
		expand(d.newChallenge), expand(d.newLockout), expand(d.newFamily), expand(d.newCustody)).Scan(&ok)
	if err != nil {
		return challengeFailure(ctx)
	}
	if !ok {
		return ErrUnavailable
	}
	// The guards are only as good as their triggers: every guard trigger must
	// still be attached and enabled, and the anonymized_at check validated.
	err = q.QueryRow(ctx, `SELECT (SELECT count(*) FROM (VALUES
  ('challenges','otp_challenge_guard','guard_challenge'),
  ('challenges','otp_issuance_family_guard','guard_issuance_family'),
  ('challenges','otp_original_custody_guard','guard_original_custody'),
  ('lockouts','otp_lockout_guard','guard_lockout'),
  ('user_anonymize_erasures','otp_user_anonymize_erasure_guard','guard_user_anonymize_erasure'),
  ('user_anonymize_erasures','otp_user_anonymize_erasure_no_truncate','guard_user_anonymize_erasure'),
  ('user_anonymize_lockout_deletions','otp_user_anonymize_lockout_deletion_guard','guard_user_anonymize_erasure'),
  ('user_anonymize_lockout_deletions','otp_user_anonymize_lockout_deletion_no_truncate','guard_user_anonymize_erasure'),
  ('user_anonymize_acknowledgements','otp_user_anonymize_acknowledgement_guard','keep_user_anonymize_acknowledgement')
 ) required(rel,name,fn) WHERE EXISTS(SELECT 1 FROM pg_catalog.pg_trigger t
  WHERE t.tgrelid=pg_catalog.to_regclass($1||'.'||pg_catalog.quote_ident(required.rel)) AND t.tgname=required.name
  AND t.tgfoid=pg_catalog.to_regprocedure($1||'.'||required.fn||'()') AND NOT t.tgisinternal AND t.tgenabled IN('O','A')))=9
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint c WHERE c.conrelid=pg_catalog.to_regclass($1||'.challenges')
  AND c.conname='otp_challenge_anonymized_v1' AND c.contype='c' AND c.convalidated)`, quoted).Scan(&ok)
	if err != nil {
		return challengeFailure(ctx)
	}
	if !ok {
		return ErrUnavailable
	}
	return nil
}
