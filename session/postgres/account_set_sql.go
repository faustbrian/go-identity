package postgres

import "github.com/jackc/pgx/v5"

func accountSetParentLockSQL(schema string) string {
	return `SELECT ` + accountSetParentColumns + ` FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_account_sets p
 WHERE p.tenant_id=$1 AND p.container_id=$2 AND p.origin=$3 AND p.audience=$4 AND p.digest_version=$5 AND p.digest=$6 FOR UPDATE OF p`
}

func accountSetMemberLookupSQL(schema string) string {
	return `SELECT slot,session_id,family_id,user_id FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_account_members WHERE tenant_id=$1 AND container_id=$2 ORDER BY slot LIMIT 9`
}

func accountSetFirstInsertSQL(schema string) string {
	prefix := pgx.Identifier{schema}.Sanitize()
	return `WITH parent AS (
 INSERT INTO ` + prefix + `.session_account_sets(tenant_id,container_id,origin,audience,set_version,digest_version,digest,created_at,expires_at,active_session_id)
 VALUES($1,$2,$3,$4,1,$5,$6,$7,$8,$9) ON CONFLICT DO NOTHING RETURNING tenant_id,container_id)
 INSERT INTO ` + prefix + `.session_account_members(tenant_id,container_id,slot,session_id,family_id,user_id)
 SELECT tenant_id,container_id,$10,$9,$11,$12 FROM parent ON CONFLICT DO NOTHING`
}

func accountSetAdvanceSQL(schema string) string {
	return `UPDATE ` + pgx.Identifier{schema}.Sanitize() + `.session_account_sets SET set_version=$3::numeric,active_session_id=$4
 WHERE tenant_id=$1 AND container_id=$2 AND set_version=$5::numeric AND origin=$6 AND audience=$7
 AND digest_version=$8 AND digest=$9 AND created_at=$10 AND expires_at=$11`
}

func accountSetAppendSQL(schema string) string {
	return `INSERT INTO ` + pgx.Identifier{schema}.Sanitize() + `.session_account_members(tenant_id,container_id,slot,session_id,family_id,user_id)
 VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`
}

func accountSetEffectInsertSQL(schema string) string {
	return `INSERT INTO ` + pgx.Identifier{schema}.Sanitize() + `.session_account_set_effects(tenant_id,command_id,binding_digest) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`
}

func accountSetEffectLookupSQL(schema string) string {
	return `SELECT binding_digest FROM ` + pgx.Identifier{schema}.Sanitize() + `.session_account_set_effects WHERE tenant_id=$1 AND command_id=$2`
}
