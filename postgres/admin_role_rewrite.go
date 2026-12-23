package postgres

import (
	"context"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

// maxAdminAssignmentRewrite bounds one catalog deletion's assignment rewrite.
// A deletion that reaches more users must be split by the catalog owner.
const maxAdminAssignmentRewrite = 1000

// RewriteRoleAssignmentsForRemovedRole removes roleID from every direct user
// role assignment in w. A non-empty replacement takes its place, and each set
// stays sorted and free of duplicates. Every affected user's authority_version
// and version advance, so sessions holding the old assignment re-evaluate.
//
// The caller is the catalog deletion's Work owner. It must already hold the
// catalog revision exclusively, so no role set can assign roleID meanwhile,
// and must validate replacement at the new revision. More than 1000 affected
// users returns identity.ConflictError and writes nothing. It returns the
// number of rewritten users.
func RewriteRoleAssignmentsForRemovedRole(ctx context.Context, w Work, roleID, replacement authorization.RoleID) (int, error) {
	if _, err := authorization.NewRoleID(string(roleID)); err != nil || roleID == replacement {
		return 0, identity.InvalidInputError{Field: "admin_role_rewrite"}
	}
	if replacement != "" {
		if _, err := authorization.NewRoleID(string(replacement)); err != nil {
			return 0, identity.InvalidInputError{Field: "admin_role_rewrite"}
		}
	}
	return rewriteAdminAssignments(ctx, w, "role_ids", string(roleID), string(replacement))
}

// RewriteRoleAssignmentsForRemovedStatement removes statementID from every
// direct user statement assignment in w, under the same lock, bound and
// version rules as RewriteRoleAssignmentsForRemovedRole. Statements are only
// detached; a catalog role's own statements are the catalog owner's rows.
func RewriteRoleAssignmentsForRemovedStatement(ctx context.Context, w Work, statementID authorization.StatementID) (int, error) {
	if _, err := authorization.NewStatementID(string(statementID)); err != nil {
		return 0, identity.InvalidInputError{Field: "admin_statement_rewrite"}
	}
	return rewriteAdminAssignments(ctx, w, "statement_ids", string(statementID), "")
}

// adminRewriteSQL holds the two fixed statements per assignment column. The
// column is one of two constants, never caller input.
var adminRewriteSQL = map[string][2]string{
	"role_ids":      adminRewriteStatements("role_ids"),
	"statement_ids": adminRewriteStatements("statement_ids"),
}

func adminRewriteStatements(column string) [2]string {
	count := `SELECT count(*) FROM (SELECT 1 FROM identity.user_role_assignments WHERE ` + column + ` @> jsonb_build_array($1::text) LIMIT 1001) affected`
	// Users are locked in (tenant, user) order, the order role sets use.
	rewrite := `WITH locked AS (
 SELECT u.tenant_id,u.user_id FROM identity.users u JOIN identity.user_role_assignments a ON a.tenant_id=u.tenant_id AND a.user_id=u.user_id
 WHERE a.` + column + ` @> jsonb_build_array($1::text) ORDER BY u.tenant_id,u.user_id FOR UPDATE OF u
), rewritten AS (
 UPDATE identity.user_role_assignments a SET ` + column + `=(
  SELECT coalesce(jsonb_agg(v ORDER BY v COLLATE "C"),'[]'::jsonb) FROM (
   SELECT DISTINCT CASE WHEN e=$1 THEN $2 ELSE e END AS v FROM jsonb_array_elements_text(a.` + column + `) e WHERE e<>$1 OR $2<>''
  ) s
 ),updated_at=now() FROM locked l WHERE a.tenant_id=l.tenant_id AND a.user_id=l.user_id RETURNING a.tenant_id,a.user_id
), advanced AS (
 UPDATE identity.users u SET authority_version=authority_version+1,version=version+1 FROM rewritten r WHERE u.tenant_id=r.tenant_id AND u.user_id=r.user_id RETURNING 1
) SELECT count(*) FROM advanced`
	return [2]string{count, rewrite}
}

func rewriteAdminAssignments(ctx context.Context, w Work, column, id, replacement string) (int, error) {
	if ctx == nil {
		return 0, identity.InvalidInputError{Field: "context"}
	}
	statements := adminRewriteSQL[column]
	affected, err := adminRewriteCount(ctx, w, statements[0], id)
	if err != nil {
		return 0, err
	}
	if affected > maxAdminAssignmentRewrite {
		return 0, identity.ConflictError{}
	}
	if affected == 0 {
		return 0, nil
	}
	rewritten, err := adminRewriteCount(ctx, w, statements[1], id, replacement)
	if err != nil {
		return 0, err
	}
	if rewritten != affected {
		// The catalog's exclusive revision lock makes the set stable; a
		// different count means that lock was not held.
		return 0, identity.ConflictError{}
	}
	return rewritten, nil
}

func adminRewriteCount(ctx context.Context, w Work, sql string, args ...any) (int, error) {
	rows, err := w.Query(ctx, sql, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var n int64
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return 0, err
		}
		return 0, identity.UnavailableError{}
	}
	if err := rows.Scan(&n); err != nil {
		return 0, identity.UnavailableError{}
	}
	if rows.Next() || rows.Err() != nil {
		return 0, identity.UnavailableError{}
	}
	return int(n), nil
}
