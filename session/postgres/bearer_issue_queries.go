package postgres

func bearerAliasInstallationFenceSQL(schema string) string {
	return `UPDATE ` + schema + `.sessions SET state=state WHERE false`
}

func bearerAliasLookupSQL(schema string) string {
	return `SELECT p.source_session_id,p.source_version::text,e.issued_at,p.expires_at,p.user_id FROM ` + schema + `.bearer_alias_payloads p JOIN ` + schema + `.bearer_aliases e USING(tenant_id,command_id) WHERE p.tenant_id=$1 AND p.digest_version=$2 AND p.digest=$3 AND p.audience=$4`
}

func bearerAliasInsertSQL(schema string) string {
	return `INSERT INTO ` + schema + `.bearer_aliases(tenant_id,command_id,purpose,lookup_commitment,issued_at,effect_digest) VALUES($1,$2,$3,$4,$5,$6)`
}

func bearerAliasPayloadInsertSQL(schema string) string {
	return `INSERT INTO ` + schema + `.bearer_alias_payloads(tenant_id,command_id,user_id,source_session_id,source_version,audience,digest_version,digest,expires_at) VALUES($1,$2,$3,$4,$5::numeric,$6,$7,$8,$9)`
}

func bearerAliasRecoverySQL(schema string) string {
	return `SELECT lookup_commitment,issued_at,effect_digest FROM ` + schema + `.bearer_aliases WHERE tenant_id=$1 AND command_id=$2 AND purpose=$3`
}
