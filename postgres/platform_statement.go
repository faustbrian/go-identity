package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math"
	"slices"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const (
	// platformStatementMaxBody is the canonical body size the catalog stores.
	platformStatementMaxBody      = 65536
	platformStatementCreateAction = "identity.platform.permission-statement.create"
	platformStatementUpdateAction = "identity.platform.permission-statement.update"
	// platformStatementRecord is the kernel plan and audit subject type.
	platformStatementRecord = "platform_permission_statement"
)

// PlatformStatementCreateRequest creates one permission statement. The
// statement's PermissionID must be empty: the owner assigns the stable
// statement ID, derived from the original command, so a same-key retry
// returns the same ID.
type PlatformStatementCreateRequest struct {
	IdempotencyKey authorization.IdempotencyKey
	Actor          authorization.Subject
	Statement      authorization.PermissionStatement
	// Admission, when set, rechecks the caller's session custody inside
	// every Work this request runs; see PlatformAdmission.
	Admission PlatformAdmission
}

// PlatformStatementCreateResult is the created statement at version 1 and
// the catalog policy version its command committed.
type PlatformStatementCreateResult struct {
	Statement     authorization.VersionedPermissionStatement
	PolicyVersion authorization.Revision
}

// PlatformStatementUpdateRequest replaces one statement's complete body.
// Replacement.PermissionID must be empty or equal StatementID.
// ExpectedVersion fences the statement's current version: a stale one is
// ConflictError.
type PlatformStatementUpdateRequest struct {
	IdempotencyKey  authorization.IdempotencyKey
	Actor           authorization.Subject
	StatementID     authorization.StatementID
	ExpectedVersion uint64
	Replacement     authorization.PermissionStatement
	// Admission, when set, rechecks the caller's session custody inside
	// every Work this request runs; see PlatformAdmission.
	Admission PlatformAdmission
}

// PlatformStatementUpdateResult is the replaced statement, the roles that
// bind it at the committed policy version, sorted, and that version.
type PlatformStatementUpdateResult struct {
	Statement     authorization.VersionedPermissionStatement
	AffectedRoles []authorization.RoleID
	PolicyVersion authorization.Revision
}

// CreatePermissionStatement creates one statement. A policy denial, or an
// actor that is not an active control-plane user, is ForbiddenError; a
// catalog that moved since the decision, or is full, is ConflictError.
//
// The decision's resource ID is the derived statement ID, which the caller
// cannot know in advance, so grants for create must be type-level: a
// statement on resource type identity.platform with no resource ID.
func (s *PlatformCatalogService) CreatePermissionStatement(ctx context.Context, r PlatformStatementCreateRequest) (PlatformStatementCreateResult, error) {
	if s == nil || ctx == nil || r.Statement.PermissionID != "" {
		return PlatformStatementCreateResult{}, identity.InvalidInputError{Field: "platform_statement_create"}
	}
	item := &platformStatementItem{body: r.Statement.Clone()}
	p := &platformPhase{service: s, action: platformStatementCreateAction, key: r.IdempotencyKey, actorSubject: r.Actor, item: item, admit: r.Admission}
	if err := s.run(ctx, p); err != nil {
		return PlatformStatementCreateResult{}, err
	}
	return PlatformStatementCreateResult{Statement: item.result.Statement, PolicyVersion: item.result.PolicyVersion}, nil
}

// UpdatePermissionStatement replaces one statement's body. A built-in
// statement is ForbiddenError, an unknown one InvalidInputError, and a
// retiring one or a stale ExpectedVersion ConflictError.
func (s *PlatformCatalogService) UpdatePermissionStatement(ctx context.Context, r PlatformStatementUpdateRequest) (PlatformStatementUpdateResult, error) {
	if s == nil || ctx == nil || r.ExpectedVersion == 0 || r.ExpectedVersion >= math.MaxInt64 {
		return PlatformStatementUpdateResult{}, identity.InvalidInputError{Field: "platform_statement_update"}
	}
	if _, err := authorization.NewStatementID(string(r.StatementID)); err != nil || (r.Replacement.PermissionID != "" && string(r.Replacement.PermissionID) != string(r.StatementID)) {
		return PlatformStatementUpdateResult{}, identity.InvalidInputError{Field: "platform_statement_update"}
	}
	item := &platformStatementItem{body: r.Replacement.Clone()}
	p := &platformPhase{service: s, action: platformStatementUpdateAction, key: r.IdempotencyKey, actorSubject: r.Actor, record: string(r.StatementID), expected: r.ExpectedVersion, item: item, admit: r.Admission}
	if err := s.run(ctx, p); err != nil {
		return PlatformStatementUpdateResult{}, err
	}
	return item.result, nil
}

// platformStatementID derives a created statement's canonical ID from its
// original command. It is domain separated from the built-in statement IDs.
func platformStatementID(global string, command identity.CommandID) authorization.StatementID {
	sum := sha256.Sum256([]byte("identity.platform.statement-id.v1\x00" + global + "\x00" + string(command)))
	return authorization.StatementID(base64.RawURLEncoding.EncodeToString(sum[:16]))
}

type platformStatementItem struct {
	body   authorization.PermissionStatement
	wire   []byte
	result PlatformStatementUpdateResult
}

func (i *platformStatementItem) id(p *platformPhase) authorization.StatementID {
	return authorization.StatementID(p.record)
}

func (i *platformStatementItem) prepare(s *PlatformCatalogService, p *platformPhase, command identity.CommandID) error {
	if p.action == platformStatementCreateAction {
		p.record = string(platformStatementID(s.config.Catalog.c.GlobalAuthorityID, command))
	}
	i.body.PermissionID = authorization.PermissionID(p.record)
	wire, err := encodePlatformStatement(i.body)
	if err != nil || len(wire) > platformStatementMaxBody {
		return identity.InvalidInputError{Field: "permission_statement"}
	}
	i.wire = wire
	return nil
}

func (i *platformStatementItem) intent(p *platformPhase) []identity.FeatureField {
	digest := sha256.Sum256(i.wire)
	return []identity.FeatureField{
		{Name: "platform.statement.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: p.record}},
		// The body can exceed a feature field's 8 KiB, so the intent binds
		// its digest; the item keeps the body and the result is checked
		// against it.
		{Name: "platform.statement.body-digest", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
		{Name: "platform.statement.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.expected}},
	}
}

func (i *platformStatementItem) audit(*platformPhase) map[string]string {
	digest := sha256.Sum256(i.wire)
	return map[string]string{"platform.statement.body_digest": base64.RawURLEncoding.EncodeToString(digest[:])}
}

func (i *platformStatementItem) preflight(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error {
	if p.action != platformStatementUpdateAction {
		return nil
	}
	var version int64
	var builtin, retiring bool
	err := s.pool.Raw().QueryRow(ctx, `SELECT version,builtin,retiring FROM identity.platform_statements WHERE global_authority_id=$1 AND statement_id=$2`, s.config.Catalog.c.GlobalAuthorityID, p.record).Scan(&version, &builtin, &retiring)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return identity.InvalidInputError{Field: "statement_id"}
	case err != nil || version < 1:
		return platformFailure(ctx, identity.UnavailableError{})
	case builtin:
		s.logDenial(ctx, p.binding.CommandID, p, "builtin")
		return identity.ForbiddenError{}
	case retiring || uint64(version) != p.expected:
		return identity.ConflictError{}
	}
	return nil
}

func (i *platformStatementItem) apply(ctx context.Context, w Work, p *platformPhase, state platformCatalogState) (platformCatalogState, func(context.Context, Work, authorization.Revision) error, error) {
	conflict := identity.ConflictError{CommandID: p.binding.CommandID}
	id := i.id(p)
	current, _, found := state.statement(id)
	if p.action == platformStatementCreateAction {
		if found || len(state.statements) >= PlatformCatalogMaxStatements {
			return platformCatalogState{}, nil, conflict
		}
	} else {
		if !found || state.builtin[id] || current.Retiring {
			return platformCatalogState{}, nil, conflict
		}
		existing, err := decodePlatformStatement(current.Body)
		if err != nil {
			return platformCatalogState{}, nil, identity.UnavailableError{}
		}
		versioned := authorization.VersionedPermissionStatement{StatementID: id, Statement: existing, Version: current.Version}
		if _, err := versioned.Replace(p.expected, i.body, p.expected+1); errors.Is(err, authorization.ErrRevisionConflict) {
			return platformCatalogState{}, nil, conflict
		} else if err != nil {
			return platformCatalogState{}, nil, identity.InvalidInputError{Field: "permission_statement"}
		}
	}
	next := state.withStatement(platformCatalogStatement{ID: id, Version: p.expected + 1, Body: i.wire})
	write := func(ctx context.Context, w Work, to authorization.Revision) error {
		global := p.service.config.Catalog.c.GlobalAuthorityID
		if p.action == platformStatementCreateAction {
			if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statements(global_authority_id,statement_id,version,body,builtin,retiring) VALUES($1,$2,1,$3,false,false)`, global, p.record, i.wire); err != nil {
				return err
			}
		} else {
			count, err := w.Exec(ctx, `UPDATE identity.platform_statements SET version=$3,body=$4 WHERE global_authority_id=$1 AND statement_id=$2 AND version=$5 AND NOT builtin AND NOT retiring`, global, p.record, int64(p.expected+1), i.wire, int64(p.expected))
			if err != nil {
				return err
			}
			if count != 1 {
				return conflict
			}
		}
		_, err := w.Exec(ctx, `INSERT INTO identity.platform_statement_versions(global_authority_id,statement_id,version,policy_version,body,retiring) VALUES($1,$2,$3,$4,$5,false)`, global, p.record, int64(p.expected+1), int64(to), i.wire)
		return err
	}
	return next, write, nil
}

// committed reads the original command's result from the history rows it
// wrote, never from a later catalog state.
func (i *platformStatementItem) committed(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error {
	global := s.config.Catalog.c.GlobalAuthorityID
	var policy, version int64
	var body []byte
	err := s.pool.Raw().QueryRow(ctx, `SELECT v.policy_version,s.version,s.body FROM identity.platform_policy_versions v JOIN identity.platform_statement_versions s ON s.global_authority_id=v.global_authority_id AND s.policy_version=v.policy_version WHERE v.global_authority_id=$1 AND v.command_id=$2 AND s.statement_id=$3`, global, string(p.binding.CommandID), p.record).Scan(&policy, &version, &body)
	if err != nil {
		return identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	statement, err := decodePlatformStatement(body)
	if err != nil || policy < 2 || uint64(version) != p.expected+1 || !slices.Equal(body, i.wire) {
		return identity.ConflictError{CommandID: p.binding.CommandID}
	}
	out := PlatformStatementUpdateResult{Statement: authorization.VersionedPermissionStatement{StatementID: i.id(p), Statement: statement, Version: uint64(version)}, PolicyVersion: authorization.Revision(policy), AffectedRoles: []authorization.RoleID{}}
	if out.Statement.Validate() != nil {
		return identity.UnavailableError{}
	}
	if p.action == platformStatementUpdateAction {
		if out.AffectedRoles, err = s.rolesBindingAt(ctx, i.id(p), out.PolicyVersion); err != nil {
			return identity.UnavailableError{}
		}
	}
	i.result = out
	return nil
}

// rolesBindingAt returns, sorted, the roles whose latest version at or before
// policy binds id. Tombstoned roles carry no statement list and never match.
func (s *PlatformCatalogService) rolesBindingAt(ctx context.Context, id authorization.StatementID, policy authorization.Revision) ([]authorization.RoleID, error) {
	rows, err := s.pool.Raw().Query(ctx, `SELECT r.role_id FROM (SELECT DISTINCT ON (role_id) role_id,statement_ids FROM identity.platform_role_versions WHERE global_authority_id=$1 AND policy_version<=$2 ORDER BY role_id,version DESC) r WHERE r.statement_ids @> jsonb_build_array($3::text) LIMIT 257`, s.config.Catalog.c.GlobalAuthorityID, int64(policy), string(id))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []authorization.RoleID{}
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return nil, err
		}
		out = append(out, authorization.RoleID(role))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > PlatformCatalogMaxRoles {
		return nil, identity.UnavailableError{}
	}
	slices.Sort(out)
	return out, nil
}
