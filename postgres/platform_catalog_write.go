package postgres

import (
	"context"
	"slices"
	"strings"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

const (
	// PlatformCatalogMaxStatements bounds the platform catalog's current
	// statements. A create past it is refused with ConflictError.
	PlatformCatalogMaxStatements = 1024
	// PlatformCatalogMaxRoles bounds the platform catalog's current roles.
	PlatformCatalogMaxRoles = 256
	// platformStatementPage keeps one page of bodies under Work's 1 MiB
	// result budget: 15 bodies of at most 64 KiB each.
	platformStatementPage = 15
	// platformRowPage keeps one page of IDs under Work's 256-row budget.
	platformRowPage = 200
)

// platformCatalogState is the complete current catalog read inside one Work
// after the revision row is locked FOR UPDATE. Statements and roles are
// sorted by ID; each role's statement IDs are sorted.
type platformCatalogState struct {
	statements []platformCatalogStatement
	builtin    map[authorization.StatementID]bool
	roles      []platformCatalogRole
	// builtinRole marks the immutable built-in roles.
	builtinRole map[authorization.RoleID]bool
}

func (s platformCatalogState) statement(id authorization.StatementID) (platformCatalogStatement, int, bool) {
	i, found := slices.BinarySearchFunc(s.statements, id, func(item platformCatalogStatement, id authorization.StatementID) int {
		return strings.Compare(string(item.ID), string(id))
	})
	if !found {
		return platformCatalogStatement{}, i, false
	}
	return s.statements[i], i, true
}

// withStatement returns a copy of s with statement put in ID order,
// replacing any current statement with its ID.
func (s platformCatalogState) withStatement(statement platformCatalogStatement) platformCatalogState {
	out := platformCatalogState{statements: slices.Clone(s.statements), builtin: s.builtin, roles: s.roles, builtinRole: s.builtinRole}
	if _, i, found := s.statement(statement.ID); found {
		out.statements[i] = statement
	} else {
		out.statements = slices.Insert(out.statements, i, statement)
	}
	return out
}

func (s platformCatalogState) role(id authorization.RoleID) (platformCatalogRole, int, bool) {
	i, found := slices.BinarySearchFunc(s.roles, id, func(item platformCatalogRole, id authorization.RoleID) int {
		return strings.Compare(string(item.ID), string(id))
	})
	if !found {
		return platformCatalogRole{}, i, false
	}
	return s.roles[i], i, true
}

// withRole returns a copy of s with role put in ID order, replacing any
// current role with its ID.
func (s platformCatalogState) withRole(role platformCatalogRole) platformCatalogState {
	out := platformCatalogState{statements: s.statements, builtin: s.builtin, roles: slices.Clone(s.roles), builtinRole: s.builtinRole}
	if _, i, found := s.role(role.ID); found {
		out.roles[i] = role
	} else {
		out.roles = slices.Insert(out.roles, i, role)
	}
	return out
}

// withoutStatement returns a copy of s without the statement id.
func (s platformCatalogState) withoutStatement(id authorization.StatementID) platformCatalogState {
	out := platformCatalogState{statements: slices.Clone(s.statements), builtin: s.builtin, roles: s.roles, builtinRole: s.builtinRole}
	if _, i, found := s.statement(id); found {
		out.statements = slices.Delete(out.statements, i, i+1)
	}
	return out
}

// withoutRole returns a copy of s without the role id.
func (s platformCatalogState) withoutRole(id authorization.RoleID) platformCatalogState {
	out := platformCatalogState{statements: s.statements, builtin: s.builtin, roles: slices.Clone(s.roles), builtinRole: s.builtinRole}
	if _, i, found := s.role(id); found {
		out.roles = slices.Delete(out.roles, i, i+1)
	}
	return out
}

// loadPlatformCatalogState reads the whole current catalog through w in
// keyset pages that stay inside Work's row and byte budgets. The caller must
// already hold the revision row FOR UPDATE.
func loadPlatformCatalogState(ctx context.Context, w Work, global string) (platformCatalogState, error) {
	state := platformCatalogState{builtin: map[authorization.StatementID]bool{}, builtinRole: map[authorization.RoleID]bool{}}
	after := ""
	for {
		rows, err := w.Query(ctx, `SELECT statement_id,version,body,builtin,retiring FROM identity.platform_statements WHERE global_authority_id=$1 AND statement_id>$2 ORDER BY statement_id LIMIT 15`, global, after)
		if err != nil {
			return platformCatalogState{}, err
		}
		page := 0
		for rows.Next() {
			var id string
			var version int64
			var body []byte
			var builtin, retiring bool
			if err := rows.Scan(&id, &version, &body, &builtin, &retiring); err != nil || version < 1 {
				rows.Close()
				return platformCatalogState{}, identity.UnavailableError{}
			}
			state.statements = append(state.statements, platformCatalogStatement{ID: authorization.StatementID(id), Version: uint64(version), Body: slices.Clone(body), Retiring: retiring})
			if builtin {
				state.builtin[authorization.StatementID(id)] = true
			}
			after = id
			page++
		}
		if err := rows.Err(); err != nil {
			return platformCatalogState{}, err
		}
		if len(state.statements) > PlatformCatalogMaxStatements {
			return platformCatalogState{}, identity.UnavailableError{}
		}
		if page < platformStatementPage {
			break
		}
	}
	after = ""
	for {
		rows, err := w.Query(ctx, `SELECT role_id,version,name,builtin,retiring FROM identity.platform_roles WHERE global_authority_id=$1 AND role_id>$2 ORDER BY role_id LIMIT 200`, global, after)
		if err != nil {
			return platformCatalogState{}, err
		}
		page := 0
		for rows.Next() {
			var id, name string
			var version int64
			var builtin, retiring bool
			if err := rows.Scan(&id, &version, &name, &builtin, &retiring); err != nil || version < 1 {
				rows.Close()
				return platformCatalogState{}, identity.UnavailableError{}
			}
			state.roles = append(state.roles, platformCatalogRole{ID: authorization.RoleID(id), Version: uint64(version), Name: name, Statements: []authorization.StatementID{}, Retiring: retiring})
			if builtin {
				state.builtinRole[authorization.RoleID(id)] = true
			}
			after = id
			page++
		}
		if err := rows.Err(); err != nil {
			return platformCatalogState{}, err
		}
		if len(state.roles) > PlatformCatalogMaxRoles {
			return platformCatalogState{}, identity.UnavailableError{}
		}
		if page < platformRowPage {
			break
		}
	}
	afterRole, afterStatement := "", ""
	for {
		rows, err := w.Query(ctx, `SELECT role_id,statement_id FROM identity.platform_role_statements WHERE global_authority_id=$1 AND (role_id,statement_id)>($2,$3) ORDER BY role_id,statement_id LIMIT 200`, global, afterRole, afterStatement)
		if err != nil {
			return platformCatalogState{}, err
		}
		page := 0
		for rows.Next() {
			var role, statement string
			if err := rows.Scan(&role, &statement); err != nil {
				rows.Close()
				return platformCatalogState{}, identity.UnavailableError{}
			}
			i, found := slices.BinarySearchFunc(state.roles, authorization.RoleID(role), func(item platformCatalogRole, id authorization.RoleID) int {
				return strings.Compare(string(item.ID), string(id))
			})
			if !found || len(state.roles[i].Statements) >= 256 {
				rows.Close()
				return platformCatalogState{}, identity.UnavailableError{}
			}
			state.roles[i].Statements = append(state.roles[i].Statements, authorization.StatementID(statement))
			afterRole, afterStatement = role, statement
			page++
		}
		if err := rows.Err(); err != nil {
			return platformCatalogState{}, err
		}
		if page < platformRowPage {
			break
		}
	}
	// The columns are COLLATE "C", so keyset order is byte order; sorting
	// again keeps the digest independent of that assumption.
	slices.SortFunc(state.statements, func(a, b platformCatalogStatement) int { return strings.Compare(string(a.ID), string(b.ID)) })
	slices.SortFunc(state.roles, func(a, b platformCatalogRole) int { return strings.Compare(string(a.ID), string(b.ID)) })
	for i := range state.roles {
		slices.Sort(state.roles[i].Statements)
	}
	return state, nil
}

// advancePlatformCatalog moves the locked catalog from policy version from to
// from+1 for command, recording next's digest and counts. It must run at the
// Work's top level, before any history row that references the new version.
func advancePlatformCatalog(ctx context.Context, w Work, global string, from authorization.Revision, command identity.CommandID, next platformCatalogState) (authorization.Revision, error) {
	if from == 0 || from >= authorization.Revision(1<<63-1) {
		return 0, identity.UnavailableError{}
	}
	to := from + 1
	digest, err := platformCatalogDigest(global, uint64(to), next.statements, next.roles)
	if err != nil {
		return 0, identity.UnavailableError{}
	}
	statements, roles := int64(len(next.statements)), int64(len(next.roles))
	if _, err := w.Exec(ctx, `INSERT INTO identity.platform_policy_versions(global_authority_id,policy_version,catalog_digest,statement_count,role_count,command_id,committed_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, global, int64(to), digest[:], statements, roles, string(command)); err != nil {
		return 0, err
	}
	moved, err := w.Exec(ctx, `UPDATE identity.platform_authorities SET policy_version=$2,catalog_digest=$3,statement_count=$4,role_count=$5,updated_at=clock_timestamp() WHERE global_authority_id=$1 AND policy_version=$6`, global, int64(to), digest[:], statements, roles, int64(from))
	if err != nil {
		return 0, err
	}
	if moved != 1 {
		return 0, identity.ConflictError{CommandID: command}
	}
	return to, nil
}
