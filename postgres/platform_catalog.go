package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math"
	"slices"
	"time"
	"unicode/utf8"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// PlatformAdministratorRoleID is the built-in platform role seeded at policy
// version 1. It is immutable: platform role update and delete refuse it.
const PlatformAdministratorRoleID authorization.RoleID = "platform.administrator"

const platformAdministratorRoleName = "Platform administrator"

// platformBuiltinActions are the operations the built-in administrator role
// may perform, each on the resource type its owner decides it on
// (platformBuiltinResource). A new seed gets every action;
// PlatformCatalogSetup.UpgradeBuiltins adds an action added here later to an
// already seeded catalog and replaces a built-in whose body changed.
var platformBuiltinActions = []authorization.Action{
	"identity.admin.permission-check",
	"identity.admin.user-delete",
	"identity.admin.user-role-set",
	"identity.platform.permission-statement.create",
	"identity.platform.permission-statement.delete",
	"identity.platform.permission-statement.update",
	"identity.platform.role.create",
	"identity.platform.role.delete",
	"identity.platform.role.update",
}

// platformBuiltinStatementID derives a stable canonical statement ID from the
// built-in action, so every deployment seeds identical built-in statements.
func platformBuiltinStatementID(action authorization.Action) authorization.StatementID {
	sum := sha256.Sum256([]byte("identity.platform.builtin-statement.v1\x00" + string(action)))
	return authorization.StatementID(base64.RawURLEncoding.EncodeToString(sum[:16]))
}

// platformBuiltinResource is the resource type an action's owner decides on:
// the administrative user owners decide on the target user, the permission
// check on its own resource, and the platform catalog owner on
// identity.platform. go-authorization matches resource types exactly, so a
// statement on another type would never grant the action.
func platformBuiltinResource(action authorization.Action) authorization.ResourceType {
	return platformBuiltinResourceOf(action)
}

// platformBuiltinResourceOf is this release's mapping; tests replace it to
// seed an earlier release's catalog through the same encoder.
var platformBuiltinResourceOf = currentPlatformBuiltinResource

func currentPlatformBuiltinResource(action authorization.Action) authorization.ResourceType {
	switch action {
	case adminUserRoleSetAction, adminUserDeleteAction:
		return adminUserRoleSetSubject
	case adminPermissionCheckAction:
		return adminPermissionCheckResource
	}
	return platformResourceType
}

// platformBuiltinCatalog returns the built-in statements and role in canonical
// form. Statement and role versions are 1.
func platformBuiltinCatalog() ([]platformCatalogStatement, platformCatalogRole, error) {
	statements := make([]platformCatalogStatement, 0, len(platformBuiltinActions))
	ids := make([]authorization.StatementID, 0, len(platformBuiltinActions))
	for _, action := range platformBuiltinActions {
		id := platformBuiltinStatementID(action)
		body, err := encodePlatformStatement(authorization.PermissionStatement{PermissionID: authorization.PermissionID(id), ResourceType: platformBuiltinResource(action), Action: action})
		if err != nil {
			return nil, platformCatalogRole{}, err
		}
		statements = append(statements, platformCatalogStatement{ID: id, Version: 1, Body: body})
		ids = append(ids, id)
	}
	slices.Sort(ids)
	role, err := authorization.NewRole(PlatformAdministratorRoleID, platformAdministratorRoleName, ids, 1)
	if err != nil {
		return nil, platformCatalogRole{}, identity.UnavailableError{}
	}
	return statements, platformCatalogRole{ID: role.RoleID, Version: 1, Name: role.Name, Statements: role.StatementIDs}, nil
}

// PlatformCatalogConfig selects one deployment's platform authority catalog.
type PlatformCatalogConfig struct {
	// GlobalAuthorityID is the deployment's global authority, as for global
	// authority advance; the catalog is deployment-wide, not per tenant.
	GlobalAuthorityID string
	// MaximumDuration bounds each pool read; at most 10 seconds.
	MaximumDuration time.Duration
}

// PlatformCatalogSnapshot is the current catalog's identity at one immutable
// policy version.
type PlatformCatalogSnapshot struct {
	PolicyVersion  authorization.Revision
	StatementCount int
	RoleCount      int
	Digest         [32]byte
}

// PlatformCatalog reads the platform role and permission statement catalog.
// It implements the administrative role assignment catalog port: every
// method is bounded, honors ctx and supports concurrent calls. It grants
// nothing; callers authorize their own actions.
type PlatformCatalog struct {
	pool *database.Pool
	c    PlatformCatalogConfig
}

var _ AdminRoleCatalog = (*PlatformCatalog)(nil)

// NewPlatformCatalog validates the selection without IO.
func NewPlatformCatalog(pool *database.Pool, c PlatformCatalogConfig) (*PlatformCatalog, error) {
	if pool == nil || pool.Raw() == nil || !validPlatformGlobal(c.GlobalAuthorityID) || c.MaximumDuration <= 0 || c.MaximumDuration > 10*time.Second {
		return nil, identity.InvalidInputError{Field: "platform_catalog"}
	}
	return &PlatformCatalog{pool: pool, c: c}, nil
}

// validPlatformGlobal requires 1..128 bytes of valid UTF-8 without control
// characters, NUL included.
func validPlatformGlobal(id string) bool {
	if len(id) < 1 || len(id) > 128 || !utf8.ValidString(id) {
		return false
	}
	for _, r := range id {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f {
			return false
		}
	}
	return true
}

// CurrentRevision returns the current immutable policy version. An
// uninitialized catalog or any read failure is UnavailableError; the result
// is always positive on success.
func (p *PlatformCatalog) CurrentRevision(ctx context.Context) (authorization.Revision, error) {
	snapshot, err := p.Snapshot(ctx)
	if err != nil {
		return 0, err
	}
	return snapshot.PolicyVersion, nil
}

// Snapshot returns the current policy version, counts and catalog digest.
func (p *PlatformCatalog) Snapshot(ctx context.Context) (PlatformCatalogSnapshot, error) {
	if p == nil || ctx == nil {
		return PlatformCatalogSnapshot{}, identity.UnavailableError{}
	}
	bounded, cancel := context.WithTimeout(ctx, p.c.MaximumDuration)
	defer cancel()
	var version int64
	var digest []byte
	var statements, roles int32
	err := p.pool.Raw().QueryRow(bounded, `SELECT policy_version,catalog_digest,statement_count,role_count FROM identity.platform_authorities WHERE global_authority_id=$1`, p.c.GlobalAuthorityID).Scan(&version, &digest, &statements, &roles)
	if err != nil {
		if e := ctx.Err(); e != nil {
			return PlatformCatalogSnapshot{}, e
		}
		return PlatformCatalogSnapshot{}, identity.UnavailableError{}
	}
	return platformSnapshot(version, digest, statements, roles)
}

func platformSnapshot(version int64, digest []byte, statements, roles int32) (PlatformCatalogSnapshot, error) {
	if version < 1 || len(digest) != 32 || statements < 0 || roles < 0 {
		return PlatformCatalogSnapshot{}, identity.UnavailableError{}
	}
	return PlatformCatalogSnapshot{PolicyVersion: authorization.Revision(version), StatementCount: int(statements), RoleCount: int(roles), Digest: [32]byte(digest)}, nil
}

// ContainsAssignment reports whether every role and statement ID exists in
// the catalog at rev, retiring ones included. It reads only through w and
// locks the catalog revision FOR SHARE, so a concurrent catalog change cannot
// commit between this check and the caller's write. A rev other than the
// current policy version is authorization.ErrRevisionConflict.
func (p *PlatformCatalog) ContainsAssignment(ctx context.Context, w Work, rev authorization.Revision, roles []authorization.RoleID, statements []authorization.StatementID) (bool, error) {
	if err := p.lockRevision(ctx, w, rev, false); err != nil {
		return false, err
	}
	known, err := p.count(ctx, w, `SELECT count(DISTINCT id) FROM jsonb_array_elements_text($2::jsonb) id JOIN identity.platform_roles r ON r.global_authority_id=$1 AND r.role_id=id`, roles)
	if err != nil || known != len(uniqueStrings(roles)) {
		return false, err
	}
	known, err = p.count(ctx, w, `SELECT count(DISTINCT id) FROM jsonb_array_elements_text($2::jsonb) id JOIN identity.platform_statements s ON s.global_authority_id=$1 AND s.statement_id=id`, statements)
	if err != nil {
		return false, err
	}
	return known == len(uniqueStrings(statements)), nil
}

// Retiring returns the listed IDs that are retiring at rev, in input order
// without duplicates. It reads only through w under the same FOR SHARE
// revision lock and stale-revision rule as ContainsAssignment.
func (p *PlatformCatalog) Retiring(ctx context.Context, w Work, rev authorization.Revision, roles []authorization.RoleID, statements []authorization.StatementID) ([]authorization.RoleID, []authorization.StatementID, error) {
	if err := p.lockRevision(ctx, w, rev, false); err != nil {
		return nil, nil, err
	}
	retiringRoles, err := p.retiring(ctx, w, `SELECT r.role_id FROM jsonb_array_elements_text($2::jsonb) id JOIN identity.platform_roles r ON r.global_authority_id=$1 AND r.role_id=id WHERE r.retiring`, roles)
	if err != nil {
		return nil, nil, err
	}
	retiringStatements, err := p.retiring(ctx, w, `SELECT s.statement_id FROM jsonb_array_elements_text($2::jsonb) id JOIN identity.platform_statements s ON s.global_authority_id=$1 AND s.statement_id=id WHERE s.retiring`, statements)
	if err != nil {
		return nil, nil, err
	}
	return keepListed(roles, retiringRoles), keepListed(statements, retiringStatements), nil
}

// lockRevision locks the catalog revision row through w and requires rev to
// equal the current policy version.
func (p *PlatformCatalog) lockRevision(ctx context.Context, w Work, rev authorization.Revision, exclusive bool) error {
	if p == nil || ctx == nil || rev == 0 || uint64(rev) > math.MaxInt64 {
		return identity.UnavailableError{}
	}
	lock := " FOR SHARE"
	if exclusive {
		lock = " FOR UPDATE"
	}
	rows, err := w.Query(ctx, `SELECT policy_version FROM identity.platform_authorities WHERE global_authority_id=$1`+lock, p.c.GlobalAuthorityID)
	if err != nil {
		return err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return identity.UnavailableError{}
	}
	var current int64
	if err := rows.Scan(&current); err != nil {
		return err
	}
	if rows.Next() {
		return identity.UnavailableError{}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if current < 1 {
		return identity.UnavailableError{}
	}
	if authorization.Revision(current) != rev {
		return authorization.ErrRevisionConflict
	}
	return nil
}

func (p *PlatformCatalog) count(ctx context.Context, w Work, sql string, ids any) (int, error) {
	wire, err := platformIDList(ids)
	if err != nil {
		return 0, identity.UnavailableError{}
	}
	rows, err := w.Query(ctx, sql, p.c.GlobalAuthorityID, string(wire))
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
		return 0, err
	}
	return int(n), rows.Err()
}

func (p *PlatformCatalog) retiring(ctx context.Context, w Work, sql string, ids any) (map[string]bool, error) {
	wire, err := platformIDList(ids)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	rows, err := w.Query(ctx, sql, p.c.GlobalAuthorityID, string(wire))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	found := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		found[id] = true
	}
	return found, rows.Err()
}

// platformIDList encodes an ID list as a JSON array, never null, of at most
// 256 entries.
func platformIDList(ids any) ([]byte, error) {
	var n int
	switch v := ids.(type) {
	case []authorization.RoleID:
		n = len(v)
	case []authorization.StatementID:
		n = len(v)
	default:
		return nil, identity.UnavailableError{}
	}
	if n == 0 {
		return []byte("[]"), nil
	}
	if n > 256 {
		return nil, identity.InvalidInputError{Field: "platform_catalog_ids"}
	}
	wire, err := json.Marshal(ids)
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return wire, nil
}

func uniqueStrings[T ~string](ids []T) []T {
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

func keepListed[T ~string](listed []T, found map[string]bool) []T {
	var out []T
	seen := map[T]bool{}
	for _, id := range listed {
		if found[string(id)] && !seen[id] {
			out = append(out, id)
			seen[id] = true
		}
	}
	return out
}

// InitializePlatformCatalog seeds the built-in platform statements and the
// platform.administrator role at policy version 1 through w, inside the
// caller's original command, recording that command's ID as version 1's
// command. An already initialized catalog is
// ConflictError: initialization never resets or reseeds an existing catalog.
func (p *PlatformCatalog) InitializePlatformCatalog(ctx context.Context, w Work) (PlatformCatalogSnapshot, error) {
	if p == nil || ctx == nil {
		return PlatformCatalogSnapshot{}, identity.UnavailableError{}
	}
	if err := w.usable(); err != nil {
		return PlatformCatalogSnapshot{}, err
	}
	command := w.state.binding.CommandID
	if _, err := identity.ParseCommandID(string(command)); err != nil {
		return PlatformCatalogSnapshot{}, identity.InvalidInputError{Field: "platform_catalog_command"}
	}
	statements, role, err := platformBuiltinCatalog()
	if err != nil {
		return PlatformCatalogSnapshot{}, err
	}
	digest, err := platformCatalogDigest(p.c.GlobalAuthorityID, 1, statements, []platformCatalogRole{role})
	if err != nil {
		return PlatformCatalogSnapshot{}, identity.UnavailableError{}
	}
	g := p.c.GlobalAuthorityID
	inserted, err := w.Exec(ctx, `INSERT INTO identity.platform_authorities(global_authority_id,policy_version,catalog_digest,statement_count,role_count,updated_at) VALUES($1,1,$2,$3,1,clock_timestamp()) ON CONFLICT(global_authority_id) DO NOTHING`, g, digest[:], int64(len(statements)))
	if err != nil {
		return PlatformCatalogSnapshot{}, err
	}
	if inserted != 1 {
		return PlatformCatalogSnapshot{}, identity.ConflictError{}
	}
	if _, err := w.Exec(ctx, `INSERT INTO identity.platform_policy_versions(global_authority_id,policy_version,catalog_digest,statement_count,role_count,command_id,committed_at) VALUES($1,1,$2,$3,1,$4,clock_timestamp())`, g, digest[:], int64(len(statements)), string(command)); err != nil {
		return PlatformCatalogSnapshot{}, err
	}
	for _, s := range statements {
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statements(global_authority_id,statement_id,version,body,builtin,retiring) VALUES($1,$2,1,$3,true,false)`, g, string(s.ID), s.Body); err != nil {
			return PlatformCatalogSnapshot{}, err
		}
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statement_versions(global_authority_id,statement_id,version,policy_version,body,retiring) VALUES($1,$2,1,1,$3,false)`, g, string(s.ID), s.Body); err != nil {
			return PlatformCatalogSnapshot{}, err
		}
	}
	ids, err := json.Marshal(role.Statements)
	if err != nil {
		return PlatformCatalogSnapshot{}, identity.UnavailableError{}
	}
	if _, err := w.Exec(ctx, `INSERT INTO identity.platform_roles(global_authority_id,role_id,version,name,builtin,retiring) VALUES($1,$2,1,$3,true,false)`, g, string(role.ID), role.Name); err != nil {
		return PlatformCatalogSnapshot{}, err
	}
	if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_versions(global_authority_id,role_id,version,policy_version,name,statement_ids,retiring) VALUES($1,$2,1,1,$3,$4::jsonb,false)`, g, string(role.ID), role.Name, string(ids)); err != nil {
		return PlatformCatalogSnapshot{}, err
	}
	for _, id := range role.Statements {
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_statements(global_authority_id,role_id,statement_id) VALUES($1,$2,$3)`, g, string(role.ID), string(id)); err != nil {
			return PlatformCatalogSnapshot{}, err
		}
	}
	return PlatformCatalogSnapshot{PolicyVersion: 1, StatementCount: len(statements), RoleCount: 1, Digest: digest}, nil
}
