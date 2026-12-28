package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// PlatformRoleDeleteCancelRequest abandons an unfinished role delete.
// ExpectedVersion is the delete's own ExpectedVersion, the role version the
// delete started from. Cancelling is decided on the delete action: whoever
// may delete the role may abandon its delete.
type PlatformRoleDeleteCancelRequest struct {
	Actor           authorization.Subject
	RoleID          authorization.RoleID
	ExpectedVersion uint64
	// Admission, when set, rechecks the caller's session custody inside
	// the cancel's Work; see PlatformAdmission.
	Admission PlatformAdmission
}

// PlatformStatementDeleteCancelRequest abandons an unfinished statement
// delete, as PlatformRoleDeleteCancelRequest does for a role.
type PlatformStatementDeleteCancelRequest struct {
	Actor           authorization.Subject
	StatementID     authorization.StatementID
	ExpectedVersion uint64
	// Admission, when set, rechecks the caller's session custody inside
	// the cancel's Work; see PlatformAdmission.
	Admission PlatformAdmission
}

// CancelRoleDelete abandons an unfinished role delete: the role stops
// retiring, at a new version, so assignments may gain it again, and the role
// the delete named as its replacement is no longer pinned. Holders the drain
// already rewrote keep the replacement; a cancel reverses no drain progress.
// The result's Phase is PlatformDeletionCancelled, and repeating the same
// cancel returns it again with the same policy version. The delete the
// cancel abandoned can no longer continue: repeating it is ConflictError, and
// a new delete starts from the role's new version. A policy denial or an
// inactive actor is ForbiddenError, as is a built-in role; a delete that
// never started is InvalidInputError; a finished delete, a newer delete of the
// same role or a moved catalog is ConflictError. Without
// PlatformDeletionCancelMigrationSource installed it is UnavailableError.
func (s *PlatformCatalogService) CancelRoleDelete(ctx context.Context, r PlatformRoleDeleteCancelRequest) (PlatformDeletionResult, error) {
	if s == nil || ctx == nil || r.ExpectedVersion == 0 || r.ExpectedVersion >= math.MaxInt64-1 {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: "platform_role_delete_cancel"}
	}
	if _, err := authorization.NewRoleID(string(r.RoleID)); err != nil {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: "platform_role_delete_cancel"}
	}
	d := platformDeletion{kind: "role", action: platformRoleDeleteAction, id: string(r.RoleID), from: r.ExpectedVersion, admit: r.Admission}
	return s.cancelDeletion(ctx, r.Actor, d)
}

// CancelPermissionStatementDelete abandons an unfinished statement delete, as
// CancelRoleDelete does for a role. A statement's role detachments happen
// only when it is removed, so a cancel has none to undo.
func (s *PlatformCatalogService) CancelPermissionStatementDelete(ctx context.Context, r PlatformStatementDeleteCancelRequest) (PlatformDeletionResult, error) {
	if s == nil || ctx == nil || r.ExpectedVersion == 0 || r.ExpectedVersion >= math.MaxInt64-1 {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: "platform_statement_delete_cancel"}
	}
	if _, err := authorization.NewStatementID(string(r.StatementID)); err != nil {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: "platform_statement_delete_cancel"}
	}
	d := platformDeletion{kind: "statement", action: platformStatementDeleteAction, id: string(r.StatementID), from: r.ExpectedVersion, admit: r.Admission}
	return s.cancelDeletion(ctx, r.Actor, d)
}

// cancelDeletion authorizes the cancel, raises its definite refusals from the
// catalog before any command is reserved, and runs the cancel as one original
// command, which rechecks everything under the catalog lock.
func (s *PlatformCatalogService) cancelDeletion(ctx context.Context, actor authorization.Subject, d platformDeletion) (PlatformDeletionResult, error) {
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	p := &platformPhase{service: s, action: d.action, actorSubject: actor, record: d.id}
	if d.kind == "role" {
		p.recordKey = platformRoleKey(s.config.Catalog.c.GlobalAuthorityID, authorization.RoleID(d.id))
	}
	if err := s.authorize(bounded, p, ""); err != nil {
		return PlatformDeletionResult{}, err
	}
	st, err := s.readDeletion(bounded, d)
	if err != nil {
		return PlatformDeletionResult{}, platformFailure(bounded, err)
	}
	if !st.started {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: d.kind + "_id"}
	}
	// The start keeps the delete's disposition; the cancel abandons exactly
	// that delete.
	d.replacement, d.detach = st.startReplacement, st.startDetach
	cancelled, policy, err := s.readCancel(bounded, d)
	if err != nil {
		return PlatformDeletionResult{}, platformFailure(bounded, err)
	}
	switch {
	case cancelled:
		return PlatformDeletionResult{Phase: PlatformDeletionCancelled, PolicyVersion: policy}, nil
	case st.finished || !st.newest:
		return PlatformDeletionResult{}, identity.ConflictError{}
	case st.builtin:
		s.logDenial(bounded, "", p, "builtin")
		return PlatformDeletionResult{}, identity.ForbiddenError{}
	case !st.present || !st.retiring || st.version <= d.from:
		return PlatformDeletionResult{}, identity.ConflictError{}
	}
	return s.runDeletionStep(ctx, actor, d, &platformCancelItem{deletion: d}, st.version)
}

// readCancel reads, outside Work, whether this delete was cancelled and at
// which policy version.
func (s *PlatformCatalogService) readCancel(ctx context.Context, d platformDeletion) (bool, authorization.Revision, error) {
	var policy int64
	err := s.pool.Raw().QueryRow(ctx, `SELECT policy_version FROM identity.platform_deletion_cancels WHERE global_authority_id=$1 AND kind=$2 AND item_id=$3 AND from_version=$4`, s.config.Catalog.c.GlobalAuthorityID, d.kind, d.id, int64(d.from)).Scan(&policy)
	switch {
	case err == nil:
		return true, authorization.Revision(policy), nil
	case errors.Is(err, pgx.ErrNoRows):
		return false, 0, nil
	}
	return false, 0, identity.UnavailableError{}
}

// platformCancelItem stops a retiring item's delete: the item stops retiring
// at a new version and the cancel is recorded against the delete's start.
type platformCancelItem struct {
	deletion platformDeletion
	out      PlatformDeletionResult
}

func (i *platformCancelItem) prepare(*PlatformCatalogService, *platformPhase, identity.CommandID) error {
	return nil
}

func (i *platformCancelItem) intent(p *platformPhase) []identity.FeatureField {
	return i.deletion.intent(p, "cancel")
}

func (i *platformCancelItem) audit(*platformPhase) map[string]string {
	return i.deletion.audit("cancel")
}

func (i *platformCancelItem) preflight(context.Context, *PlatformCatalogService, *platformPhase) error {
	return nil
}

func (i *platformCancelItem) apply(ctx context.Context, w Work, p *platformPhase, state platformCatalogState) (platformCatalogState, func(context.Context, Work, authorization.Revision) error, error) {
	conflict := identity.ConflictError{CommandID: p.binding.CommandID}
	d := i.deletion
	global := p.service.config.Catalog.c.GlobalAuthorityID
	// Under the catalog lock: the delete is still the item's newest, has
	// neither finished nor been cancelled, and the item still retires.
	open, err := platformDeletionOpenInWork(ctx, w, global, d)
	if err != nil {
		return platformCatalogState{}, nil, err
	}
	if !open {
		return platformCatalogState{}, nil, conflict
	}
	var next platformCatalogState
	var write func(context.Context, Work, authorization.Revision) error
	if d.kind == "role" {
		role, _, found := state.role(authorization.RoleID(d.id))
		if !found || state.builtinRole[role.ID] || !role.Retiring || role.Version != p.expected {
			return platformCatalogState{}, nil, conflict
		}
		role.Version, role.Retiring = p.expected+1, false
		next = state.withRole(role)
		write = func(ctx context.Context, w Work, to authorization.Revision) error {
			statements, err := json.Marshal(role.Statements)
			if err != nil {
				return identity.UnavailableError{}
			}
			count, err := w.Exec(ctx, `UPDATE identity.platform_roles SET version=$3,retiring=false WHERE global_authority_id=$1 AND role_id=$2 AND version=$4 AND retiring AND NOT builtin`, global, d.id, int64(p.expected+1), int64(p.expected))
			if err != nil {
				return err
			}
			if count != 1 {
				return conflict
			}
			if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_versions(global_authority_id,role_id,version,policy_version,name,statement_ids,retiring) VALUES($1,$2,$3,$4,$5,$6::jsonb,false)`, global, d.id, int64(p.expected+1), int64(to), role.Name, string(statements)); err != nil {
				return err
			}
			return i.recordCancel(ctx, w, p, to)
		}
		return next, write, nil
	}
	statement, _, found := state.statement(authorization.StatementID(d.id))
	if !found || state.builtin[statement.ID] || !statement.Retiring || statement.Version != p.expected {
		return platformCatalogState{}, nil, conflict
	}
	statement.Version, statement.Retiring = p.expected+1, false
	next = state.withStatement(statement)
	write = func(ctx context.Context, w Work, to authorization.Revision) error {
		count, err := w.Exec(ctx, `UPDATE identity.platform_statements SET version=$3,retiring=false WHERE global_authority_id=$1 AND statement_id=$2 AND version=$4 AND retiring AND NOT builtin`, global, d.id, int64(p.expected+1), int64(p.expected))
		if err != nil {
			return err
		}
		if count != 1 {
			return conflict
		}
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statement_versions(global_authority_id,statement_id,version,policy_version,body,retiring) VALUES($1,$2,$3,$4,$5,false)`, global, d.id, int64(p.expected+1), int64(to), statement.Body); err != nil {
			return err
		}
		return i.recordCancel(ctx, w, p, to)
	}
	return next, write, nil
}

// platformDeletionOpenInWork reports, inside Work, whether d's start is the
// item's newest and has neither a finish nor a cancel.
func platformDeletionOpenInWork(ctx context.Context, w Work, global string, d platformDeletion) (bool, error) {
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.platform_deletion_starts s WHERE s.global_authority_id=$1 AND s.kind=$2 AND s.item_id=$3 AND s.from_version=$4
 AND NOT EXISTS(SELECT 1 FROM identity.platform_deletion_finishes f WHERE f.global_authority_id=s.global_authority_id AND f.kind=s.kind AND f.item_id=s.item_id AND f.from_version=s.from_version)
 AND NOT EXISTS(SELECT 1 FROM identity.platform_deletion_cancels c WHERE c.global_authority_id=s.global_authority_id AND c.kind=s.kind AND c.item_id=s.item_id AND c.from_version=s.from_version)
 AND NOT EXISTS(SELECT 1 FROM identity.platform_deletion_starts n WHERE n.global_authority_id=s.global_authority_id AND n.kind=s.kind AND n.item_id=s.item_id AND n.from_version>s.from_version))`, global, d.kind, d.id, int64(d.from))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var open bool
	if !rows.Next() || rows.Scan(&open) != nil || rows.Next() || rows.Err() != nil {
		return false, identity.UnavailableError{}
	}
	return open, nil
}

func (i *platformCancelItem) recordCancel(ctx context.Context, w Work, p *platformPhase, to authorization.Revision) error {
	d := i.deletion
	_, err := w.Exec(ctx, `INSERT INTO identity.platform_deletion_cancels(global_authority_id,kind,item_id,from_version,command_id,policy_version) VALUES($1,$2,$3,$4,$5,$6)`, p.service.config.Catalog.c.GlobalAuthorityID, d.kind, d.id, int64(d.from), string(p.binding.CommandID), int64(to))
	return err
}

func (i *platformCancelItem) committed(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error {
	var policy int64
	if err := s.pool.Raw().QueryRow(ctx, `SELECT policy_version FROM identity.platform_deletion_cancels WHERE global_authority_id=$1 AND kind=$2 AND item_id=$3 AND from_version=$4 AND command_id=$5`, s.config.Catalog.c.GlobalAuthorityID, i.deletion.kind, i.deletion.id, int64(i.deletion.from), string(p.binding.CommandID)).Scan(&policy); err != nil {
		return identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	i.out = PlatformDeletionResult{Phase: PlatformDeletionCancelled, PolicyVersion: authorization.Revision(policy)}
	return nil
}

func (i *platformCancelItem) result() PlatformDeletionResult { return i.out }
