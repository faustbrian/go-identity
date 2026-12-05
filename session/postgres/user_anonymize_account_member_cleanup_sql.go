package postgres

import "github.com/jackc/pgx/v5"

// The account-set base fixes tenant, container and user at attributes 1, 2
// and 6. Its container-leading keys cannot bound a cross-container subject
// scan; an incomplete or incorrectly keyed concurrent build cannot activate
// sweeping. The native scope_id domain fixes bytewise key ordering.
const accountMemberSweepIndexReadySQL = `SELECT EXISTS (
 SELECT 1 FROM pg_catalog.pg_index i
 JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
 JOIN pg_catalog.pg_am a ON a.oid=c.relam
 WHERE i.indexrelid=pg_catalog.to_regclass($1) AND i.indrelid=pg_catalog.to_regclass($2)
 AND i.indisvalid AND i.indisready AND i.indislive
 AND a.amname='btree' AND i.indnkeyatts=3 AND i.indnatts=3
 AND i.indpred IS NULL AND i.indexprs IS NULL
 AND i.indkey[0]=1 AND i.indkey[1]=6 AND i.indkey[2]=2
 AND i.indoption[0]=0 AND i.indoption[1]=0 AND i.indoption[2]=0
 AND i.indcollation[0]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[1]='pg_catalog."C"'::pg_catalog.regcollation
 AND i.indcollation[2]='pg_catalog."C"'::pg_catalog.regcollation
)`

func accountMemberSweepCandidatesSQL(schema string) string {
	// An equality lets PostgreSQL drop user_id from the requested order; for
	// dense subjects it then walks the tenant/container primary key and
	// filters siblings. The same-value range still selects exactly one user,
	// while keeping the subject-leading index's order in the plan.
	return `SELECT container_id FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_account_members
 WHERE tenant_id=$1 AND user_id BETWEEN $2 AND $2 ORDER BY user_id,container_id LIMIT $3::integer`
}

func accountMemberSweepParentSQL(schema string) string {
	return `SELECT set_version::text FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_account_sets
 WHERE tenant_id=$1 AND container_id=$2 FOR UPDATE`
}

func accountMemberSweepTargetSQL(schema string) string {
	members := pgx.Identifier{schema, "session_account_members"}.Sanitize()
	return `SELECT m.session_id, EXISTS(SELECT 1 FROM ` + members + ` AS sibling
 WHERE sibling.tenant_id=m.tenant_id AND sibling.container_id=m.container_id AND sibling.user_id<>m.user_id)
 FROM ` + members + ` AS m WHERE m.tenant_id=$1 AND m.container_id=$2 AND m.user_id=$3`
}

func accountMemberSweepAdvanceSQL(schema string) string {
	return `UPDATE ` + pgx.Identifier{schema}.Sanitize() + `.session_account_sets
 SET set_version=set_version+1,active_session_id=CASE WHEN active_session_id=$4 THEN NULL ELSE active_session_id END
 WHERE tenant_id=$1 AND container_id=$2 AND set_version=$3::text::numeric`
}

func accountMemberSweepDeleteSQL(schema string) string {
	return `DELETE FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_account_members
 WHERE tenant_id=$1 AND container_id=$2 AND user_id=$3 AND session_id=$4`
}

func accountMemberSweepDeleteParentSQL(schema string) string {
	return `DELETE FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_account_sets
 WHERE tenant_id=$1 AND container_id=$2 AND set_version=$3::text::numeric`
}
