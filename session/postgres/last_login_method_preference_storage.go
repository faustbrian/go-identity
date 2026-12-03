package postgres

// These statements only persist preference decisions. The native caller owns
// current user/session authorization and executes them in its existing Work.
// Each instant is the original Work database clock in storedTimeLayout.
func lastLoginMethodOptInSQL(schema string) string {
	return `INSERT INTO ` + schema + `.last_login_methods AS preference
 (tenant_id,user_id,namespace,notice_version,consented_at)
 VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(tenant_id,user_id,namespace) DO UPDATE
 SET notice_version=EXCLUDED.notice_version,consented_at=EXCLUDED.consented_at,
 method=NULL,observed_at=NULL,expires_at=NULL,cleared_at=NULL
 WHERE preference.notice_version<>EXCLUDED.notice_version
 AND preference.consented_at<=EXCLUDED.consented_at`
}

func lastLoginMethodWithdrawSQL(schema string) string {
	return `DELETE FROM ` + schema + `.last_login_methods
 WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3 AND notice_version=$4`
}

func lastLoginMethodClearSQL(schema string) string {
	// Clearing consent-only rows also fences successful signins already in
	// flight. A newer observation must survive an older command's delayed clear;
	// keeping the separate watermark avoids renewing or discarding that proof.
	return `UPDATE ` + schema + `.last_login_methods
 SET method=CASE WHEN observed_at>$5 THEN method ELSE NULL END,
 observed_at=CASE WHEN observed_at>$5 THEN observed_at ELSE NULL END,
 expires_at=CASE WHEN observed_at>$5 THEN expires_at ELSE NULL END,
 cleared_at=CASE WHEN cleared_at IS NULL OR cleared_at<$5 THEN $5 ELSE cleared_at END
 WHERE tenant_id=$1 AND user_id=$2 AND namespace=$3 AND notice_version=$4
 AND consented_at<=$5 AND (cleared_at IS NULL OR cleared_at<$5)`
}
