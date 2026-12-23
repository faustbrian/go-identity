package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const (
	platformRoleCreateAction = "identity.platform.role.create"
	platformRoleUpdateAction = "identity.platform.role.update"
	// platformRoleRecord is the kernel plan and audit subject type.
	platformRoleRecord = "platform_role"
	// platformBuiltinRolePrefix is reserved for built-in roles.
	platformBuiltinRolePrefix = "platform."
	// PlatformRoleImpactLimit bounds the assignment count a role update
	// reports; past it the count is truncated.
	PlatformRoleImpactLimit = 1000
)

// PlatformRoleCreateRequest creates one role. RoleID is the caller's stable
// ID; the "platform." prefix is reserved for built-in roles. Name and
// StatementIDs follow authorization.NewRole: the name is NFC-normalized,
// trimmed and at most 128 bytes, and the statement IDs are sorted,
// duplicate-free and at most 256.
type PlatformRoleCreateRequest struct {
	IdempotencyKey authorization.IdempotencyKey
	Actor          authorization.Subject
	RoleID         authorization.RoleID
	Name           string
	StatementIDs   []authorization.StatementID
	// Admission, when set, rechecks the caller's session custody inside
	// every Work this request runs; see PlatformAdmission.
	Admission PlatformAdmission
}

// PlatformRoleCreateResult is the created role at version 1 and the catalog
// policy version its command committed.
type PlatformRoleCreateResult struct {
	Role          authorization.Role
	PolicyVersion authorization.Revision
}

// PlatformRoleUpdateRequest replaces one role's name and complete statement
// set. ExpectedVersion fences the role's current version: a stale one is
// ConflictError.
type PlatformRoleUpdateRequest struct {
	IdempotencyKey  authorization.IdempotencyKey
	Actor           authorization.Subject
	RoleID          authorization.RoleID
	ExpectedVersion uint64
	Name            string
	StatementIDs    []authorization.StatementID
	// Admission, when set, rechecks the caller's session custody inside
	// every Work this request runs; see PlatformAdmission.
	Admission PlatformAdmission
}

// PlatformRoleImpact is what a role update changes for its holders. The
// count is exact at commit only if every tenant's AdminRoleService uses the
// same PlatformCatalog, whose revision lock orders role sets against the
// update.
// AddedStatements and RemovedStatements are sorted. Assignments counts the
// direct user role assignments, across every tenant, that hold the role when
// the update commits, up to PlatformRoleImpactLimit; AssignmentsTruncated
// reports more.
type PlatformRoleImpact struct {
	AddedStatements      []authorization.StatementID
	RemovedStatements    []authorization.StatementID
	Assignments          int
	AssignmentsTruncated bool
}

// PlatformRoleUpdateResult is the replaced role, its assignment impact and
// the catalog policy version its command committed.
type PlatformRoleUpdateResult struct {
	Role          authorization.Role
	Impact        PlatformRoleImpact
	PolicyVersion authorization.Revision
}

// CreateRole creates one role. A policy denial, or an actor that is not an
// active control-plane user, is ForbiddenError; an invalid role, a reserved
// ID or an unknown statement is InvalidInputError; an existing role, a
// retiring statement, a full catalog or a catalog that moved since the
// decision is ConflictError.
func (s *PlatformCatalogService) CreateRole(ctx context.Context, r PlatformRoleCreateRequest) (PlatformRoleCreateResult, error) {
	if s == nil || ctx == nil {
		return PlatformRoleCreateResult{}, identity.InvalidInputError{Field: "platform_role_create"}
	}
	item := &platformRoleItem{name: r.Name, statements: slices.Clone(r.StatementIDs)}
	p := &platformPhase{service: s, action: platformRoleCreateAction, key: r.IdempotencyKey, actorSubject: r.Actor, record: string(r.RoleID), item: item, admit: r.Admission}
	if err := s.run(ctx, p); err != nil {
		return PlatformRoleCreateResult{}, err
	}
	return PlatformRoleCreateResult{Role: item.result.Role, PolicyVersion: item.result.PolicyVersion}, nil
}

// UpdateRole replaces one role's name and statements. A built-in role is
// ForbiddenError, an unknown role or statement InvalidInputError, and a
// retiring role, an added retiring statement or a stale ExpectedVersion
// ConflictError. Removing a retiring statement is allowed.
func (s *PlatformCatalogService) UpdateRole(ctx context.Context, r PlatformRoleUpdateRequest) (PlatformRoleUpdateResult, error) {
	if s == nil || ctx == nil || r.ExpectedVersion == 0 || r.ExpectedVersion >= math.MaxInt64 {
		return PlatformRoleUpdateResult{}, identity.InvalidInputError{Field: "platform_role_update"}
	}
	item := &platformRoleItem{name: r.Name, statements: slices.Clone(r.StatementIDs)}
	p := &platformPhase{service: s, action: platformRoleUpdateAction, key: r.IdempotencyKey, actorSubject: r.Actor, record: string(r.RoleID), expected: r.ExpectedVersion, item: item, admit: r.Admission}
	if err := s.run(ctx, p); err != nil {
		return PlatformRoleUpdateResult{}, err
	}
	return item.result, nil
}

type platformRoleItem struct {
	name       string
	statements []authorization.StatementID
	wire       string
	// impact is counted inside Work and written with the role's history.
	impact PlatformRoleImpact
	result PlatformRoleUpdateResult
}

// platformRoleKey is a role command's RecordID and audit subject ID. Role IDs
// may hold characters audit subject IDs refuse, so the key is a digest of the
// deployment and role ID; the role ID itself is bound in the intent.
func platformRoleKey(global string, role authorization.RoleID) string {
	sum := sha256.Sum256([]byte("identity.platform.role-key.v1\x00" + global + "\x00" + string(role)))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func (i *platformRoleItem) prepare(s *PlatformCatalogService, p *platformPhase, _ identity.CommandID) error {
	// Only built-ins carry the reserved prefix; an update of one reaches the
	// preflight and is refused there as ForbiddenError.
	if p.action == platformRoleCreateAction && strings.HasPrefix(p.record, platformBuiltinRolePrefix) {
		return identity.InvalidInputError{Field: "role_id"}
	}
	p.recordKey = platformRoleKey(s.config.Catalog.c.GlobalAuthorityID, authorization.RoleID(p.record))
	if i.statements == nil {
		i.statements = []authorization.StatementID{}
	}
	role, err := authorization.NewRole(authorization.RoleID(p.record), i.name, i.statements, p.expected+1)
	if err != nil {
		return identity.InvalidInputError{Field: "platform_role"}
	}
	wire, err := json.Marshal(role.StatementIDs)
	if err != nil {
		return identity.InvalidInputError{Field: "platform_role"}
	}
	i.name, i.wire = role.Name, string(wire)
	return nil
}

func (i *platformRoleItem) intent(p *platformPhase) []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "platform.role.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.record}},
		{Name: "platform.role.name", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: i.name}},
		// At most 256 IDs of 22 bytes fit one feature field.
		{Name: "platform.role.statements", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: i.wire}},
		{Name: "platform.role.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.expected}},
	}
}

// audit names the role itself, since the audit subject is the role's key.
func (i *platformRoleItem) audit(p *platformPhase) map[string]string {
	return map[string]string{"platform.role.id": p.record, "platform.role.statement_count": strconv.Itoa(len(i.statements))}
}

// preflight refuses, before reservation, what the current catalog already
// rules out. Work rechecks everything under the exclusive revision lock.
func (i *platformRoleItem) preflight(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error {
	global := s.config.Catalog.c.GlobalAuthorityID
	var version int64
	var builtin, retiring bool
	err := s.pool.Raw().QueryRow(ctx, `SELECT version,builtin,retiring FROM identity.platform_roles WHERE global_authority_id=$1 AND role_id=$2`, global, p.record).Scan(&version, &builtin, &retiring)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) || found && version < 1 {
		return platformFailure(ctx, identity.UnavailableError{})
	}
	if p.action == platformRoleCreateAction {
		var used bool
		if err := s.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.platform_role_versions WHERE global_authority_id=$1 AND role_id=$2)`, global, p.record).Scan(&used); err != nil {
			return platformFailure(ctx, err)
		}
		// A deleted role ID is never reused: its history keeps the old versions.
		if found || used {
			return identity.ConflictError{}
		}
	} else {
		switch {
		case !found:
			return identity.InvalidInputError{Field: "role_id"}
		case builtin:
			s.logDenial(ctx, p.binding.CommandID, p, "builtin")
			return identity.ForbiddenError{}
		case retiring || uint64(version) != p.expected:
			return identity.ConflictError{}
		}
	}
	var known int
	if err := s.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.platform_statements WHERE global_authority_id=$1 AND statement_id IN (SELECT jsonb_array_elements_text($2::jsonb))`, global, i.wire).Scan(&known); err != nil {
		return platformFailure(ctx, err)
	}
	if known != len(i.statements) {
		return identity.InvalidInputError{Field: "statement_ids"}
	}
	return nil
}

func (i *platformRoleItem) apply(ctx context.Context, w Work, p *platformPhase, state platformCatalogState) (platformCatalogState, func(context.Context, Work, authorization.Revision) error, error) {
	conflict := identity.ConflictError{CommandID: p.binding.CommandID}
	id := authorization.RoleID(p.record)
	current, _, found := state.role(id)
	before := []authorization.StatementID{}
	if p.action == platformRoleCreateAction {
		if found || len(state.roles) >= PlatformCatalogMaxRoles {
			return platformCatalogState{}, nil, conflict
		}
		if used, err := platformRoleUsed(ctx, w, p.service.config.Catalog.c.GlobalAuthorityID, id); err != nil || used {
			if err == nil {
				err = conflict
			}
			return platformCatalogState{}, nil, err
		}
	} else {
		if !found || state.builtinRole[id] || current.Retiring {
			return platformCatalogState{}, nil, conflict
		}
		existing, err := authorization.NewRole(id, current.Name, current.Statements, current.Version)
		if err != nil {
			return platformCatalogState{}, nil, identity.UnavailableError{}
		}
		if _, err := existing.Replace(p.expected, i.name, i.statements, p.expected+1); errors.Is(err, authorization.ErrRevisionConflict) {
			return platformCatalogState{}, nil, conflict
		} else if err != nil {
			return platformCatalogState{}, nil, identity.InvalidInputError{Field: "platform_role"}
		}
		before = current.Statements
	}
	added, removed := adminAdded(before, i.statements), adminAdded(i.statements, before)
	// Every added statement must be current and not retiring; one deleted or
	// marked retiring since the preflight is a conflict.
	for _, statement := range added {
		if s, _, ok := state.statement(statement); !ok || s.Retiring {
			return platformCatalogState{}, nil, conflict
		}
	}
	if p.action == platformRoleUpdateAction {
		count, err := countRoleAssignments(ctx, w, id)
		if err != nil {
			return platformCatalogState{}, nil, err
		}
		i.impact = PlatformRoleImpact{AddedStatements: added, RemovedStatements: removed, Assignments: min(count, PlatformRoleImpactLimit), AssignmentsTruncated: count > PlatformRoleImpactLimit}
	}
	next := state.withRole(platformCatalogRole{ID: id, Version: p.expected + 1, Name: i.name, Statements: slices.Clone(i.statements)})
	write := func(ctx context.Context, w Work, to authorization.Revision) error {
		global := p.service.config.Catalog.c.GlobalAuthorityID
		addedWire, err := json.Marshal(added)
		if err != nil {
			return identity.UnavailableError{}
		}
		removedWire, err := json.Marshal(removed)
		if err != nil {
			return identity.UnavailableError{}
		}
		if p.action == platformRoleCreateAction {
			if _, err := w.Exec(ctx, `INSERT INTO identity.platform_roles(global_authority_id,role_id,version,name,builtin,retiring) VALUES($1,$2,1,$3,false,false)`, global, p.record, i.name); err != nil {
				return err
			}
		} else {
			count, err := w.Exec(ctx, `UPDATE identity.platform_roles SET version=$3,name=$4 WHERE global_authority_id=$1 AND role_id=$2 AND version=$5 AND NOT builtin AND NOT retiring`, global, p.record, int64(p.expected+1), i.name, int64(p.expected))
			if err != nil {
				return err
			}
			if count != 1 {
				return conflict
			}
			if _, err := w.Exec(ctx, `DELETE FROM identity.platform_role_statements WHERE global_authority_id=$1 AND role_id=$2 AND statement_id IN (SELECT jsonb_array_elements_text($3::jsonb))`, global, p.record, string(removedWire)); err != nil {
				return err
			}
		}
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_statements(global_authority_id,role_id,statement_id) SELECT $1,$2,id FROM jsonb_array_elements_text($3::jsonb) id`, global, p.record, string(addedWire)); err != nil {
			return err
		}
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_versions(global_authority_id,role_id,version,policy_version,name,statement_ids,retiring) VALUES($1,$2,$3,$4,$5,$6::jsonb,false)`, global, p.record, int64(p.expected+1), int64(to), i.name, i.wire); err != nil {
			return err
		}
		if p.action == platformRoleUpdateAction {
			if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_impacts(global_authority_id,role_id,version,assignments,truncated) VALUES($1,$2,$3,$4,$5)`, global, p.record, int64(p.expected+1), int64(i.impact.Assignments), i.impact.AssignmentsTruncated); err != nil {
				return err
			}
		}
		return nil
	}
	return next, write, nil
}

// countRoleAssignments counts, up to one past the impact limit, the direct
// user role assignments in every tenant that hold role. It runs under the
// exclusive catalog revision lock, which a concurrent role set must share
// before it writes, so the count is the one at commit. That holds only if
// every tenant's AdminRoleService uses this PlatformCatalog as its catalog: a
// role set under another catalog takes no share lock on this revision. The
// containment filter is served by the user_role_assignments_role_ids_gin
// index, and the LIMIT stops the heap reads at 1001 holders. A role of middling
// density on a very large table can still lead the planner to a sequential
// scan that reads widely before it finds 1001 holders.
func countRoleAssignments(ctx context.Context, w Work, role authorization.RoleID) (int, error) {
	rows, err := w.Query(ctx, `SELECT count(*) FROM (SELECT 1 FROM identity.user_role_assignments WHERE role_ids @> jsonb_build_array($1::text) LIMIT 1001) held`, string(role))
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var count int64
	if !rows.Next() || rows.Scan(&count) != nil || rows.Next() || rows.Err() != nil || count < 0 {
		return 0, identity.UnavailableError{}
	}
	return int(count), nil
}

// committed reads the original command's result from the history rows it
// wrote, never from a later catalog state.
func (i *platformRoleItem) committed(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error {
	global := s.config.Catalog.c.GlobalAuthorityID
	var policy, version int64
	var name, statements string
	err := s.pool.Raw().QueryRow(ctx, `SELECT v.policy_version,r.version,r.name,r.statement_ids::text FROM identity.platform_policy_versions v JOIN identity.platform_role_versions r ON r.global_authority_id=v.global_authority_id AND r.policy_version=v.policy_version WHERE v.global_authority_id=$1 AND v.command_id=$2 AND r.role_id=$3`, global, string(p.binding.CommandID), p.record).Scan(&policy, &version, &name, &statements)
	if err != nil {
		return identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	var stored []authorization.StatementID
	if json.Unmarshal([]byte(statements), &stored) != nil {
		return identity.UnavailableError{}
	}
	if policy < 2 || uint64(version) != p.expected+1 || name != i.name || !slices.Equal(stored, i.statements) {
		return identity.ConflictError{CommandID: p.binding.CommandID}
	}
	role, err := authorization.NewRole(authorization.RoleID(p.record), name, stored, uint64(version))
	if err != nil {
		return identity.UnavailableError{}
	}
	out := PlatformRoleUpdateResult{Role: role, PolicyVersion: authorization.Revision(policy)}
	if p.action == platformRoleUpdateAction {
		if out.Impact, err = s.roleImpact(ctx, authorization.RoleID(p.record), uint64(version), stored); err != nil {
			return identity.UnavailableError{}
		}
	}
	i.result = out
	return nil
}

// roleImpact rebuilds an update's impact from the role's previous version
// and the assignment count recorded with the new one.
func (s *PlatformCatalogService) roleImpact(ctx context.Context, role authorization.RoleID, version uint64, after []authorization.StatementID) (PlatformRoleImpact, error) {
	var previous string
	var assignments int64
	var truncated bool
	err := s.pool.Raw().QueryRow(ctx, `SELECT p.statement_ids::text,i.assignments,i.truncated FROM identity.platform_role_versions p JOIN identity.platform_role_impacts i ON i.global_authority_id=p.global_authority_id AND i.role_id=p.role_id AND i.version=p.version+1 WHERE p.global_authority_id=$1 AND p.role_id=$2 AND p.version=$3`, s.config.Catalog.c.GlobalAuthorityID, string(role), int64(version-1)).Scan(&previous, &assignments, &truncated)
	if err != nil {
		return PlatformRoleImpact{}, err
	}
	var before []authorization.StatementID
	if json.Unmarshal([]byte(previous), &before) != nil || before == nil || assignments < 0 || assignments > PlatformRoleImpactLimit {
		return PlatformRoleImpact{}, identity.UnavailableError{}
	}
	return PlatformRoleImpact{AddedStatements: adminAdded(before, after), RemovedStatements: adminAdded(after, before), Assignments: int(assignments), AssignmentsTruncated: truncated}, nil
}

// platformRoleUsed reports whether id has any history, including a deleted
// role's tombstone; such an ID is never created again.
func platformRoleUsed(ctx context.Context, w Work, global string, id authorization.RoleID) (bool, error) {
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.platform_role_versions WHERE global_authority_id=$1 AND role_id=$2)`, global, string(id))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var used bool
	if !rows.Next() || rows.Scan(&used) != nil || rows.Next() || rows.Err() != nil {
		return false, identity.UnavailableError{}
	}
	return used, nil
}
