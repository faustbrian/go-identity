package postgres

import (
	"context"
	"strings"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

func requireSSOPreAuthSweepStorage(ctx context.Context, reader snapshotSweepStorageReader, schema string) error {
	_, tail, open := strings.Cut(userAnonymizeSSOPreAuthRecipientProjectionSQL, "$function$")
	body, _, closeBody := strings.Cut(tail, "$function$")
	if !open || !closeBody {
		return identity.UnavailableError{}
	}
	var ready bool
	if err := reader.QueryRow(ctx, ssoPreAuthSweepStorageSQL, schema,
		pgx.Identifier{schema, "preauth_transactions"}.Sanitize(), pgx.Identifier{schema, "preauth_transactions_sso_recipient_order"}.Sanitize(),
		pgx.Identifier{schema, "preauth_issuances"}.Sanitize(), pgx.Identifier{schema, "sso_recovery_sessions"}.Sanitize(), body).Scan(&ready); err != nil || ctx.Err() != nil {
		return readError(ctx, err)
	}
	if !ready {
		return identity.UnavailableError{}
	}
	return nil
}

const ssoPreAuthSweepStorageSQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 JOIN pg_catalog.pg_namespace n ON n.nspname=$1
 JOIN pg_catalog.pg_proc p ON p.pronamespace=n.oid AND p.proname='sso_preauth_recipient_id'
 JOIN pg_catalog.pg_language l ON l.oid=p.prolang
 WHERE i.indrelid=pg_catalog.to_regclass($2) AND i.indexrelid=pg_catalog.to_regclass($3)
 AND pg_catalog.to_regclass($4) IS NOT NULL AND pg_catalog.to_regclass($5) IS NOT NULL
 AND i.indisvalid AND i.indisready AND i.indislive AND a.amname='btree'
 AND i.indnkeyatts=3 AND i.indnatts=3 AND i.indkey[0]=1 AND i.indkey[1]=0 AND i.indkey[2]=2
 AND i.indoption[0]=0 AND i.indoption[1]=0 AND i.indoption[2]=0
 AND i.indcollation[0]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[1]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[2]='pg_catalog."C"'::pg_catalog.regcollation
 AND pg_catalog.replace(pg_catalog.pg_get_indexdef(i.indexrelid,2,false),n.nspname||'.','')='sso_preauth_recipient_id(record)'
 AND pg_catalog.replace(pg_catalog.pg_get_expr(i.indpred,i.indrelid),n.nspname||'.','')='((record IS NOT NULL) AND (sso_preauth_recipient_id(record) IS NOT NULL))'
 AND p.pronargs=1 AND p.proargtypes[0]='pg_catalog.bytea'::pg_catalog.regtype AND p.prorettype='pg_catalog.text'::pg_catalog.regtype
 AND l.lanname='plpgsql' AND p.provolatile='i' AND p.proisstrict AND p.proparallel='s' AND NOT p.prosecdef
 AND p.proconfig=ARRAY['search_path=pg_catalog']::text[] AND p.prosrc=$6
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_depend x WHERE x.classid='pg_catalog.pg_class'::pg_catalog.regclass AND x.objid=i.indexrelid
 AND x.refclassid='pg_catalog.pg_proc'::pg_catalog.regclass AND x.refobjid=p.oid)
 AND EXISTS(SELECT 1 FROM pg_catalog.pg_constraint d WHERE d.conrelid=i.indrelid
 AND d.conname='preauth_transactions_record_disposition' AND d.contype='c' AND d.convalidated)
)`

func ssoPreAuthSweepCandidatesSQL(schema string) string {
	table := pgx.Identifier{schema, "preauth_transactions"}.Sanitize()
	projection := pgx.Identifier{schema, "sso_preauth_recipient_id"}.Sanitize() + "(record)"
	return `SELECT flow_id FROM ` + table + ` WHERE tenant_id=$1 AND record IS NOT NULL AND ` + projection + ` IS NOT NULL
 AND ` + projection + ` COLLATE "C"=$2 ORDER BY flow_id LIMIT $3`
}

func ssoPreAuthSweepIssueSQL(schema string) string {
	return `SELECT p.state,p.command_id,p.fingerprint,p.generation::text,i.command_id,i.record_digest,i.binding_digest
 FROM ` + pgx.Identifier{schema, "preauth_transactions"}.Sanitize() + ` p
 JOIN ` + pgx.Identifier{schema, "preauth_issuances"}.Sanitize() + ` i ON i.tenant_id=p.tenant_id AND i.flow_id=p.flow_id
 WHERE p.tenant_id=$1 AND p.flow_id=$2 AND p.record IS NOT NULL AND i.purpose='identity.session.preauth-issue' FOR UPDATE OF p`
}

func ssoPreAuthSweepConsumeSQL(schema string) string {
	return `SELECT session_id,organization_id,recipient_id,consume_command_id,capability_id,policy_version::text,
 preauth_expires_at,capability_expires_at FROM ` + pgx.Identifier{schema, "sso_recovery_sessions"}.Sanitize() + ` WHERE tenant_id=$1 AND preauth_id=$2`
}

func ssoPreAuthSweepDisposeSQL(schema string) string {
	return `UPDATE ` + pgx.Identifier{schema, "preauth_transactions"}.Sanitize() + `
 SET record=NULL,disposal_cascade_id=$5,disposal_generation=$6::text::numeric,disposal_record_sha256=$7,disposal_profile_sha256=$8
 WHERE tenant_id=$1 AND flow_id=$2 AND state=$3 AND record=$4`
}
