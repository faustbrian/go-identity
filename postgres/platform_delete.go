package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

const (
	platformRoleDeleteAction      = "identity.platform.role.delete"
	platformStatementDeleteAction = "identity.platform.permission-statement.delete"
)

// PlatformDeletionPhase is where a two-phase platform delete stands.
type PlatformDeletionPhase uint8

const (
	// PlatformDeletionRetiring means this call marked the item retiring: it
	// still grants, but no assignment may gain it.
	PlatformDeletionRetiring PlatformDeletionPhase = iota + 1
	// PlatformDeletionDraining means direct assignments still hold the
	// retiring item; repeat the delete to continue.
	PlatformDeletionDraining
	// PlatformDeletionDeleted means the item is removed. Repeating the same
	// delete returns this again with the same policy version.
	PlatformDeletionDeleted
	// PlatformDeletionCancelled means a cancel abandoned the delete: the item
	// no longer retires. Repeating the same cancel returns this again with the
	// same policy version.
	PlatformDeletionCancelled
)

// PlatformRoleDeleteRequest deletes one role in bounded steps. Replacement,
// when set, is the role the drain gives each holder instead; empty removes
// the role from them. Repeat the same request until the phase is Deleted:
// ExpectedVersion stays the role version the delete started from, and
// Replacement must not change. Built-in roles are refused.
type PlatformRoleDeleteRequest struct {
	Actor           authorization.Subject
	RoleID          authorization.RoleID
	ExpectedVersion uint64
	Replacement     authorization.RoleID
	// Admission, when set, rechecks the caller's session custody inside
	// every Work this request runs; see PlatformAdmission.
	Admission PlatformAdmission
}

// PlatformStatementDeleteRequest deletes one statement in bounded steps.
// DetachFromRoles is the explicit role disposition: without it, a statement
// any role still binds is not removed. Repeat the same request until the
// phase is Deleted.
type PlatformStatementDeleteRequest struct {
	Actor           authorization.Subject
	StatementID     authorization.StatementID
	ExpectedVersion uint64
	DetachFromRoles bool
	// Admission, when set, rechecks the caller's session custody inside
	// every Work this request runs; see PlatformAdmission.
	Admission PlatformAdmission
}

// PlatformDeletionResult reports one delete step. Holders counts the direct
// user assignments, across tenants, that still held the item after the step,
// up to PlatformRoleImpactLimit, with HoldersTruncated past it. A draining
// step reports the holders it Rewritten and the number of tenants with a
// holder it could not rewrite in this step (BlockedTenants), such as one
// changed concurrently; repeat the delete to retry them. PolicyVersion is the
// version the step committed, or for a step that changed no catalog item, the
// catalog's current version.
type PlatformDeletionResult struct {
	Phase            PlatformDeletionPhase
	Holders          int
	HoldersTruncated bool
	Rewritten        int
	BlockedTenants   int
	// DrainBlock names a reason that blocks every holder, when one applies.
	DrainBlock PlatformDrainBlock
	// DetachedRoles lists, sorted, the roles a statement's removal gave a new
	// version without it.
	DetachedRoles []authorization.RoleID
	PolicyVersion authorization.Revision
}

// DeleteRole takes the next step of a role delete. The first call marks the
// role retiring; later calls report the holders still to drain, and once
// none remain, remove the role. A policy denial or an inactive actor is
// ForbiddenError, as is a built-in role; an unknown role or invalid
// replacement is InvalidInputError; a stale ExpectedVersion, a changed
// replacement or a moved catalog is ConflictError.
func (s *PlatformCatalogService) DeleteRole(ctx context.Context, r PlatformRoleDeleteRequest) (PlatformDeletionResult, error) {
	if s == nil || ctx == nil || r.ExpectedVersion == 0 || r.ExpectedVersion >= math.MaxInt64-1 {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: "platform_role_delete"}
	}
	if _, err := authorization.NewRoleID(string(r.RoleID)); err != nil || r.Replacement == r.RoleID {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: "platform_role_delete"}
	}
	if r.Replacement != "" {
		if _, err := authorization.NewRoleID(string(r.Replacement)); err != nil {
			return PlatformDeletionResult{}, identity.InvalidInputError{Field: "replacement"}
		}
	}
	d := platformDeletion{kind: "role", action: platformRoleDeleteAction, id: string(r.RoleID), from: r.ExpectedVersion, replacement: string(r.Replacement), admit: r.Admission}
	return s.deleteStep(ctx, r.Actor, d)
}

// DeletePermissionStatement takes the next step of a statement delete, as
// DeleteRole does. Removing the statement also detaches it from every role
// that still binds it, each getting a new version, when DetachFromRoles is
// set; otherwise a bound statement is ConflictError.
func (s *PlatformCatalogService) DeletePermissionStatement(ctx context.Context, r PlatformStatementDeleteRequest) (PlatformDeletionResult, error) {
	if s == nil || ctx == nil || r.ExpectedVersion == 0 || r.ExpectedVersion >= math.MaxInt64-1 {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: "platform_statement_delete"}
	}
	if _, err := authorization.NewStatementID(string(r.StatementID)); err != nil {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: "platform_statement_delete"}
	}
	d := platformDeletion{kind: "statement", action: platformStatementDeleteAction, id: string(r.StatementID), from: r.ExpectedVersion, detach: r.DetachFromRoles, admit: r.Admission}
	return s.deleteStep(ctx, r.Actor, d)
}

// platformDeletion is one delete request: the item, the version it started
// from and its disposition.
type platformDeletion struct {
	kind, action, id string
	from             uint64
	replacement      string
	detach           bool
	// admit is the request's session recheck, run in every step's Work.
	admit PlatformAdmission
}

// platformDeletionState is what the catalog holds for a deletion, read
// outside Work to choose the next step.
type platformDeletionState struct {
	version            uint64
	present, builtin   bool
	retiring           bool
	started            bool
	startReplacement   string
	startDetach        bool
	finished           bool
	finishPolicy       int64
	startPolicyVersion int64
	startCommand       identity.CommandID
	// newest reports that no later delete of the item started; a cancelled
	// delete is superseded by the next one.
	newest bool
}

func (s *PlatformCatalogService) readDeletion(ctx context.Context, d platformDeletion) (platformDeletionState, error) {
	global := s.config.Catalog.c.GlobalAuthorityID
	var st platformDeletionState
	table, column := "identity.platform_roles", "role_id"
	if d.kind == "statement" {
		table, column = "identity.platform_statements", "statement_id"
	}
	var version int64
	err := s.pool.Raw().QueryRow(ctx, `SELECT version,builtin,retiring FROM `+table+` WHERE global_authority_id=$1 AND `+column+`=$2`, global, d.id).Scan(&version, &st.builtin, &st.retiring)
	switch {
	case err == nil && version > 0:
		st.present, st.version = true, uint64(version)
	case !errors.Is(err, pgx.ErrNoRows):
		return platformDeletionState{}, identity.UnavailableError{}
	}
	var replacement *string
	var finish *int64
	var startCommand string
	err = s.pool.Raw().QueryRow(ctx, `SELECT s.command_id,s.replacement,s.detach_from_roles,s.policy_version,f.policy_version,NOT EXISTS(SELECT 1 FROM identity.platform_deletion_starts n WHERE n.global_authority_id=s.global_authority_id AND n.kind=s.kind AND n.item_id=s.item_id AND n.from_version>s.from_version) FROM identity.platform_deletion_starts s LEFT JOIN identity.platform_deletion_finishes f USING(global_authority_id,kind,item_id,from_version) WHERE s.global_authority_id=$1 AND s.kind=$2 AND s.item_id=$3 AND s.from_version=$4`, global, d.kind, d.id, int64(d.from)).Scan(&startCommand, &replacement, &st.startDetach, &st.startPolicyVersion, &finish, &st.newest)
	switch {
	case err == nil:
		st.started, st.startCommand = true, identity.CommandID(startCommand)
		if replacement != nil {
			st.startReplacement = *replacement
		}
		if finish != nil {
			st.finished, st.finishPolicy = true, *finish
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return platformDeletionState{}, identity.UnavailableError{}
	}
	return st, nil
}

// countHolders counts, outside Work, the direct assignments in every tenant
// that hold the item, up to one past the impact limit.
func (s *PlatformCatalogService) countHolders(ctx context.Context, d platformDeletion) (int, error) {
	column := "role_ids"
	if d.kind == "statement" {
		column = "statement_ids"
	}
	var count int64
	if err := s.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM identity.user_role_assignments WHERE `+column+` @> jsonb_build_array($1::text) LIMIT 1001) held`, d.id).Scan(&count); err != nil {
		return 0, identity.UnavailableError{}
	}
	return int(count), nil
}

func (s *PlatformCatalogService) deleteStep(ctx context.Context, actor authorization.Subject, d platformDeletion) (PlatformDeletionResult, error) {
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	p := &platformPhase{service: s, action: d.action, actorSubject: actor, record: d.id}
	if d.kind == "role" {
		p.recordKey = platformRoleKey(s.config.Catalog.c.GlobalAuthorityID, authorization.RoleID(d.id))
	}
	// Every step, including a report that writes nothing, is authorized first.
	// A step that runs no command, such as a report of the holders left or a
	// repeat after the delete finished, reads only and does not run the
	// request's Admission: the admission rechecks session custody inside a
	// Work, and such a step has none.
	if err := s.authorize(bounded, p, ""); err != nil {
		return PlatformDeletionResult{}, err
	}
	st, err := s.readDeletion(bounded, d)
	if err != nil {
		return PlatformDeletionResult{}, platformFailure(bounded, err)
	}
	switch {
	case st.finished:
		if st.startReplacement != d.replacement || st.startDetach != d.detach {
			return PlatformDeletionResult{}, identity.ConflictError{}
		}
		return s.deletedResult(bounded, d, authorization.Revision(st.finishPolicy))
	case !st.present:
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: d.kind + "_id"}
	case st.builtin:
		s.logDenial(bounded, "", p, "builtin")
		return PlatformDeletionResult{}, identity.ForbiddenError{}
	case !st.started:
		if st.retiring || st.version != d.from {
			return PlatformDeletionResult{}, identity.ConflictError{}
		}
		return s.runDeletionStep(ctx, actor, d, &platformRetireItem{deletion: d}, d.from)
	// A retiring item may have moved past its retire version since: a
	// statement delete's detach gives a retiring role a new version. The
	// start row and the retiring flag key the delete, not that version. A
	// cancelled delete leaves the item not retiring, or retiring again under
	// a newer delete's start; either way it cannot continue.
	case st.startReplacement != d.replacement || st.startDetach != d.detach || !st.retiring || !st.newest || st.version <= d.from:
		return PlatformDeletionResult{}, identity.ConflictError{}
	}
	holders, err := s.countHolders(bounded, d)
	if err != nil {
		return PlatformDeletionResult{}, platformFailure(bounded, err)
	}
	if holders > 0 {
		// A drain that stops returns its progress together with the error, so
		// the caller sees both what was rewritten and why it stopped.
		drained, drainErr := s.drain(bounded, p, d, st.startCommand)
		out := PlatformDeletionResult{Phase: PlatformDeletionDraining, Rewritten: drained.rewritten, BlockedTenants: len(drained.blocked), DrainBlock: drained.block, PolicyVersion: p.revision}
		if remaining, err := s.countHolders(bounded, d); err == nil {
			out.Holders, out.HoldersTruncated = min(remaining, PlatformRoleImpactLimit), remaining > PlatformRoleImpactLimit
		} else if drainErr == nil {
			drainErr = platformFailure(bounded, err)
		}
		return out, drainErr
	}
	out, err := s.runDeletionStep(ctx, actor, d, &platformRemoveItem{deletion: d}, st.version)
	if errors.As(err, new(identity.ConflictError)) {
		// Holders may have appeared between the read and the locked recount.
		if holders, countErr := s.countHolders(bounded, d); countErr == nil && holders > 0 {
			return PlatformDeletionResult{Phase: PlatformDeletionDraining, Holders: min(holders, PlatformRoleImpactLimit), HoldersTruncated: holders > PlatformRoleImpactLimit, PolicyVersion: p.revision}, nil
		}
	}
	return out, err
}

// runDeletionStep runs one delete step as a fresh original command. Deletes
// carry no request key ("repeat"): a repeat re-reads the catalog and takes
// whatever step is next, so a step refused inside its Work, such as by
// holders found under the lock, never blocks a later repeat.
func (s *PlatformCatalogService) runDeletionStep(ctx context.Context, actor authorization.Subject, d platformDeletion, item platformDeletionItem, expected uint64) (PlatformDeletionResult, error) {
	step := "retire"
	switch item.(type) {
	case *platformRemoveItem:
		step = "remove"
	case *platformCancelItem:
		step = "cancel"
	}
	nonce, err := identity.NewCommandID()
	if err != nil {
		return PlatformDeletionResult{}, identity.UnavailableError{}
	}
	key, err := authorization.NewIdempotencyKey([]byte(string(nonce)))
	if err != nil {
		return PlatformDeletionResult{}, identity.InvalidInputError{Field: "platform_delete"}
	}
	p := &platformPhase{service: s, action: d.action, key: key, actorSubject: actor, record: d.id, expected: expected, item: item, event: platformDeletionEvent(d.kind, step), admit: d.admit}
	if d.kind == "role" {
		p.recordKey = platformRoleKey(s.config.Catalog.c.GlobalAuthorityID, authorization.RoleID(d.id))
	}
	if err := s.run(ctx, p); err != nil {
		return PlatformDeletionResult{}, err
	}
	return item.result(), nil
}

func platformDeletionEvent(kind, step string) string {
	name := "identity.platform.role."
	if kind == "statement" {
		name = "identity.platform.permission_statement."
	}
	switch step {
	case "retire":
		return name + "retired.v1"
	case "cancel":
		return name + "delete_cancelled.v1"
	}
	return name + "deleted.v1"
}

type platformDeletionItem interface {
	platformItem
	result() PlatformDeletionResult
}

// platformHoldersError refuses a remove step that found holders under the
// lock. It is a ConflictError, so a journaled refusal replays as one.
type platformHoldersError struct{ count int }

func (platformHoldersError) Error() string { return "identity: platform item still held" }
func (platformHoldersError) Unwrap() error { return identity.ConflictError{} }

func (d platformDeletion) intent(p *platformPhase, step string) []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "platform.delete.kind", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: d.kind}},
		{Name: "platform.delete.step", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: step}},
		{Name: "platform.delete.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: d.id}},
		{Name: "platform.delete.from-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: d.from}},
		{Name: "platform.delete.replacement", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: d.replacement}},
		{Name: "platform.delete.detach-from-roles", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: d.detach}},
		{Name: "platform.delete.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: p.expected}},
	}
}

func (d platformDeletion) audit(step string) map[string]string {
	out := map[string]string{"platform.delete.step": step, "platform.delete.from_version": strconv.FormatUint(d.from, 10)}
	if d.kind == "role" {
		out["platform.role.id"] = d.id
		if d.replacement != "" {
			out["platform.role.replacement"] = d.replacement
		}
	}
	return out
}

// platformRetireItem marks the item retiring and records the deletion's start.
type platformRetireItem struct {
	deletion platformDeletion
	out      PlatformDeletionResult
}

func (i *platformRetireItem) prepare(*PlatformCatalogService, *platformPhase, identity.CommandID) error {
	return nil
}

func (i *platformRetireItem) intent(p *platformPhase) []identity.FeatureField {
	return i.deletion.intent(p, "retire")
}

func (i *platformRetireItem) audit(*platformPhase) map[string]string {
	return i.deletion.audit("retire")
}

func (i *platformRetireItem) preflight(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error {
	if i.deletion.replacement == "" {
		return nil
	}
	var retiring bool
	err := s.pool.Raw().QueryRow(ctx, `SELECT retiring FROM identity.platform_roles WHERE global_authority_id=$1 AND role_id=$2`, s.config.Catalog.c.GlobalAuthorityID, i.deletion.replacement).Scan(&retiring)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return identity.InvalidInputError{Field: "replacement"}
	case err != nil:
		return platformFailure(ctx, err)
	case retiring:
		return identity.ConflictError{}
	}
	return nil
}

func (i *platformRetireItem) apply(ctx context.Context, w Work, p *platformPhase, state platformCatalogState) (platformCatalogState, func(context.Context, Work, authorization.Revision) error, error) {
	conflict := identity.ConflictError{CommandID: p.binding.CommandID}
	d := i.deletion
	var next platformCatalogState
	var write func(context.Context, Work, authorization.Revision) error
	global := p.service.config.Catalog.c.GlobalAuthorityID
	if d.kind == "role" {
		role, _, found := state.role(authorization.RoleID(d.id))
		if !found || state.builtinRole[role.ID] || role.Retiring || role.Version != d.from {
			return platformCatalogState{}, nil, conflict
		}
		if d.replacement != "" {
			if r, _, ok := state.role(authorization.RoleID(d.replacement)); !ok || r.Retiring {
				return platformCatalogState{}, nil, conflict
			}
		}
		// A role an unfinished delete names as its replacement stays until
		// that delete finishes, so the drain never loses its target.
		if named, err := platformReplacementInUse(ctx, w, global, d.id); err != nil || named {
			if err == nil {
				err = conflict
			}
			return platformCatalogState{}, nil, err
		}
		role.Version, role.Retiring = d.from+1, true
		next = state.withRole(role)
		write = func(ctx context.Context, w Work, to authorization.Revision) error {
			statements, err := json.Marshal(role.Statements)
			if err != nil {
				return identity.UnavailableError{}
			}
			count, err := w.Exec(ctx, `UPDATE identity.platform_roles SET version=$3,retiring=true WHERE global_authority_id=$1 AND role_id=$2 AND version=$4 AND NOT builtin AND NOT retiring`, global, d.id, int64(d.from+1), int64(d.from))
			if err != nil {
				return err
			}
			if count != 1 {
				return conflict
			}
			if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_versions(global_authority_id,role_id,version,policy_version,name,statement_ids,retiring) VALUES($1,$2,$3,$4,$5,$6::jsonb,true)`, global, d.id, int64(d.from+1), int64(to), role.Name, string(statements)); err != nil {
				return err
			}
			return i.recordStart(ctx, w, p, to)
		}
	} else {
		statement, _, found := state.statement(authorization.StatementID(d.id))
		if !found || state.builtin[statement.ID] || statement.Retiring || statement.Version != d.from {
			return platformCatalogState{}, nil, conflict
		}
		statement.Version, statement.Retiring = d.from+1, true
		next = state.withStatement(statement)
		write = func(ctx context.Context, w Work, to authorization.Revision) error {
			count, err := w.Exec(ctx, `UPDATE identity.platform_statements SET version=$3,retiring=true WHERE global_authority_id=$1 AND statement_id=$2 AND version=$4 AND NOT builtin AND NOT retiring`, global, d.id, int64(d.from+1), int64(d.from))
			if err != nil {
				return err
			}
			if count != 1 {
				return conflict
			}
			if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statement_versions(global_authority_id,statement_id,version,policy_version,body,retiring) VALUES($1,$2,$3,$4,$5,true)`, global, d.id, int64(d.from+1), int64(to), statement.Body); err != nil {
				return err
			}
			return i.recordStart(ctx, w, p, to)
		}
	}
	return next, write, nil
}

func (i *platformRetireItem) recordStart(ctx context.Context, w Work, p *platformPhase, to authorization.Revision) error {
	d := i.deletion
	var replacement any
	if d.replacement != "" {
		replacement = d.replacement
	}
	_, err := w.Exec(ctx, `INSERT INTO identity.platform_deletion_starts(global_authority_id,kind,item_id,from_version,replacement,detach_from_roles,command_id,policy_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, p.service.config.Catalog.c.GlobalAuthorityID, d.kind, d.id, int64(d.from), replacement, d.detach, string(p.binding.CommandID), int64(to))
	return err
}

func (i *platformRetireItem) committed(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error {
	var policy int64
	if err := s.pool.Raw().QueryRow(ctx, `SELECT policy_version FROM identity.platform_deletion_starts WHERE global_authority_id=$1 AND kind=$2 AND item_id=$3 AND from_version=$4 AND command_id=$5`, s.config.Catalog.c.GlobalAuthorityID, i.deletion.kind, i.deletion.id, int64(i.deletion.from), string(p.binding.CommandID)).Scan(&policy); err != nil {
		return identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	holders, err := s.countHolders(ctx, i.deletion)
	if err != nil {
		return identity.UnavailableError{}
	}
	i.out = PlatformDeletionResult{Phase: PlatformDeletionRetiring, Holders: min(holders, PlatformRoleImpactLimit), HoldersTruncated: holders > PlatformRoleImpactLimit, PolicyVersion: authorization.Revision(policy)}
	return nil
}

func (i *platformRetireItem) result() PlatformDeletionResult { return i.out }

// platformRemoveItem removes a retiring item no assignment holds, detaching a
// statement from its roles first, and records the deletion's finish.
type platformRemoveItem struct {
	deletion platformDeletion
	out      PlatformDeletionResult
}

func (i *platformRemoveItem) prepare(*PlatformCatalogService, *platformPhase, identity.CommandID) error {
	return nil
}

func (i *platformRemoveItem) intent(p *platformPhase) []identity.FeatureField {
	return i.deletion.intent(p, "remove")
}

func (i *platformRemoveItem) audit(*platformPhase) map[string]string {
	return i.deletion.audit("remove")
}

func (i *platformRemoveItem) preflight(context.Context, *PlatformCatalogService, *platformPhase) error {
	return nil
}

func (i *platformRemoveItem) apply(ctx context.Context, w Work, p *platformPhase, state platformCatalogState) (platformCatalogState, func(context.Context, Work, authorization.Revision) error, error) {
	conflict := identity.ConflictError{CommandID: p.binding.CommandID}
	d := i.deletion
	global := p.service.config.Catalog.c.GlobalAuthorityID
	// The holders are counted under the exclusive revision lock, which every
	// role set sharing this catalog must take before it writes.
	column := "role_ids"
	if d.kind == "statement" {
		column = "statement_ids"
	}
	holders, err := countHoldersInWork(ctx, w, column, d.id)
	if err != nil {
		return platformCatalogState{}, nil, err
	}
	if holders > 0 {
		return platformCatalogState{}, nil, platformHoldersError{count: holders}
	}
	// The tombstone follows the item's current version, which the delete step
	// read and bound as the expected version.
	tombstone := int64(p.expected + 1)
	if d.kind == "role" {
		role, _, found := state.role(authorization.RoleID(d.id))
		if !found || state.builtinRole[role.ID] || !role.Retiring || role.Version != p.expected {
			return platformCatalogState{}, nil, conflict
		}
		write := func(ctx context.Context, w Work, to authorization.Revision) error {
			if _, err := w.Exec(ctx, `DELETE FROM identity.platform_role_statements WHERE global_authority_id=$1 AND role_id=$2`, global, d.id); err != nil {
				return err
			}
			count, err := w.Exec(ctx, `DELETE FROM identity.platform_roles WHERE global_authority_id=$1 AND role_id=$2 AND version=$3 AND retiring AND NOT builtin`, global, d.id, int64(p.expected))
			if err != nil {
				return err
			}
			if count != 1 {
				return conflict
			}
			if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_versions(global_authority_id,role_id,version,policy_version,name,statement_ids,retiring) VALUES($1,$2,$3,$4,NULL,NULL,false)`, global, d.id, tombstone, int64(to)); err != nil {
				return err
			}
			return i.recordFinish(ctx, w, p, to)
		}
		return state.withoutRole(role.ID), write, nil
	}
	id := authorization.StatementID(d.id)
	statement, _, found := state.statement(id)
	if !found || state.builtin[id] || !statement.Retiring || statement.Version != p.expected {
		return platformCatalogState{}, nil, conflict
	}
	// The explicit role disposition: every role still binding the statement
	// gets a new version without it, or the statement is not removed.
	next := state
	var detached []platformCatalogRole
	for _, role := range state.roles {
		if !slices.Contains(role.Statements, id) {
			continue
		}
		if !d.detach || state.builtinRole[role.ID] {
			return platformCatalogState{}, nil, conflict
		}
		role.Statements = slices.DeleteFunc(slices.Clone(role.Statements), func(s authorization.StatementID) bool { return s == id })
		role.Version++
		detached = append(detached, role)
		next = next.withRole(role)
	}
	next = next.withoutStatement(id)
	write := func(ctx context.Context, w Work, to authorization.Revision) error {
		for _, role := range detached {
			statements, err := json.Marshal(role.Statements)
			if err != nil {
				return identity.UnavailableError{}
			}
			count, err := w.Exec(ctx, `UPDATE identity.platform_roles SET version=$3 WHERE global_authority_id=$1 AND role_id=$2 AND version=$4`, global, string(role.ID), int64(role.Version), int64(role.Version-1))
			if err != nil {
				return err
			}
			if count != 1 {
				return conflict
			}
			if _, err := w.Exec(ctx, `INSERT INTO identity.platform_role_versions(global_authority_id,role_id,version,policy_version,name,statement_ids,retiring) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7)`, global, string(role.ID), int64(role.Version), int64(to), role.Name, string(statements), role.Retiring); err != nil {
				return err
			}
		}
		if _, err := w.Exec(ctx, `DELETE FROM identity.platform_role_statements WHERE global_authority_id=$1 AND statement_id=$2`, global, d.id); err != nil {
			return err
		}
		count, err := w.Exec(ctx, `DELETE FROM identity.platform_statements WHERE global_authority_id=$1 AND statement_id=$2 AND version=$3 AND retiring AND NOT builtin`, global, d.id, int64(p.expected))
		if err != nil {
			return err
		}
		if count != 1 {
			return conflict
		}
		if _, err := w.Exec(ctx, `INSERT INTO identity.platform_statement_versions(global_authority_id,statement_id,version,policy_version,body,retiring) VALUES($1,$2,$3,$4,NULL,false)`, global, d.id, tombstone, int64(to)); err != nil {
			return err
		}
		return i.recordFinish(ctx, w, p, to)
	}
	return next, write, nil
}

// countHoldersInWork counts, up to 1001, the direct assignments in every
// tenant whose column (role_ids or statement_ids) holds id.
func countHoldersInWork(ctx context.Context, w Work, column, id string) (int, error) {
	sql := `SELECT count(*) FROM (SELECT 1 FROM identity.user_role_assignments WHERE role_ids @> jsonb_build_array($1::text) LIMIT 1001) held`
	if column == "statement_ids" {
		sql = `SELECT count(*) FROM (SELECT 1 FROM identity.user_role_assignments WHERE statement_ids @> jsonb_build_array($1::text) LIMIT 1001) held`
	}
	rows, err := w.Query(ctx, sql, id)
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

func (i *platformRemoveItem) recordFinish(ctx context.Context, w Work, p *platformPhase, to authorization.Revision) error {
	d := i.deletion
	_, err := w.Exec(ctx, `INSERT INTO identity.platform_deletion_finishes(global_authority_id,kind,item_id,from_version,command_id,policy_version) VALUES($1,$2,$3,$4,$5,$6)`, p.service.config.Catalog.c.GlobalAuthorityID, d.kind, d.id, int64(d.from), string(p.binding.CommandID), int64(to))
	return err
}

func (i *platformRemoveItem) committed(ctx context.Context, s *PlatformCatalogService, p *platformPhase) error {
	var policy int64
	if err := s.pool.Raw().QueryRow(ctx, `SELECT policy_version FROM identity.platform_deletion_finishes WHERE global_authority_id=$1 AND kind=$2 AND item_id=$3 AND from_version=$4 AND command_id=$5`, s.config.Catalog.c.GlobalAuthorityID, i.deletion.kind, i.deletion.id, int64(i.deletion.from), string(p.binding.CommandID)).Scan(&policy); err != nil {
		return identity.UnknownCommitError{CommandID: p.binding.CommandID}
	}
	out, err := s.deletedResult(ctx, i.deletion, authorization.Revision(policy))
	if err != nil {
		return err
	}
	i.out = out
	return nil
}

// deletedResult rebuilds a finished delete's result from its history: the
// roles detached are those whose version rows the finish wrote, other than a
// deleted role's own tombstone.
func (s *PlatformCatalogService) deletedResult(ctx context.Context, d platformDeletion, policy authorization.Revision) (PlatformDeletionResult, error) {
	out := PlatformDeletionResult{Phase: PlatformDeletionDeleted, PolicyVersion: policy, DetachedRoles: []authorization.RoleID{}}
	if d.kind != "statement" {
		return out, nil
	}
	rows, err := s.pool.Raw().Query(ctx, `SELECT role_id FROM identity.platform_role_versions WHERE global_authority_id=$1 AND policy_version=$2 AND name IS NOT NULL LIMIT 257`, s.config.Catalog.c.GlobalAuthorityID, int64(policy))
	if err != nil {
		return PlatformDeletionResult{}, platformFailure(ctx, err)
	}
	defer rows.Close()
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return PlatformDeletionResult{}, identity.UnavailableError{}
		}
		out.DetachedRoles = append(out.DetachedRoles, authorization.RoleID(role))
	}
	if err := rows.Err(); err != nil || len(out.DetachedRoles) > PlatformCatalogMaxRoles {
		return PlatformDeletionResult{}, identity.UnavailableError{}
	}
	slices.Sort(out.DetachedRoles)
	return out, nil
}

func (i *platformRemoveItem) result() PlatformDeletionResult { return i.out }

// platformReplacementInUse reports whether an open role delete names role as
// its replacement: an unfinished start that is its role's newest while that
// role still retires. A cancelled delete is never open, without the pin
// reading the cancel history.
func platformReplacementInUse(ctx context.Context, w Work, global, role string) (bool, error) {
	rows, err := w.Query(ctx, `SELECT EXISTS(SELECT 1 FROM identity.platform_deletion_starts s JOIN identity.platform_roles r ON r.global_authority_id=s.global_authority_id AND r.role_id=s.item_id AND r.retiring WHERE s.global_authority_id=$1 AND s.kind='role' AND s.replacement=$2 AND NOT EXISTS(SELECT 1 FROM identity.platform_deletion_finishes f WHERE f.global_authority_id=s.global_authority_id AND f.kind=s.kind AND f.item_id=s.item_id AND f.from_version=s.from_version) AND NOT EXISTS(SELECT 1 FROM identity.platform_deletion_starts n WHERE n.global_authority_id=s.global_authority_id AND n.kind=s.kind AND n.item_id=s.item_id AND n.from_version>s.from_version))`, global, role)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var named bool
	if !rows.Next() || rows.Scan(&named) != nil || rows.Next() || rows.Err() != nil {
		return false, identity.UnavailableError{}
	}
	return named, nil
}
