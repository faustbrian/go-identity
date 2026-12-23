package postgres

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strconv"

	authorization "github.com/faustbrian/go-authorization/v5"
	identity "github.com/faustbrian/go-identity"
)

// maxAdminRewriteBatch bounds the users one RewriteRemovedAssignment call
// rewrites.
const maxAdminRewriteBatch = 100

// AdminRoleRewrite removes one role or statement the catalog deleted from the
// tenant's direct user assignments. Exactly one of RoleID and StatementID is
// set. Replacement applies to a role only: empty detaches the role, and a
// non-empty replacement takes its place. Limit is 1..100 users per call.
// AfterUserID resumes after the previous batch's Next; empty starts at the
// first user.
type AdminRoleRewrite struct {
	Actor       authorization.Subject
	RoleID      authorization.RoleID
	StatementID authorization.StatementID
	Replacement authorization.RoleID
	Limit       int
	AfterUserID identity.UserID
}

// AdminRoleRewriteResult reports one batch. Refused lists users the actor was
// definitively denied for; they keep the removed ID and need another actor.
// Next is the cursor for the following batch. Remaining is true while users
// after Next still hold the removed ID. When an error is returned, Remaining
// is always true and carries no information; resume from Next.
type AdminRoleRewriteResult struct {
	Rewritten int
	Refused   []identity.UserID
	Next      identity.UserID
	Remaining bool
}

type adminRewrite struct {
	role        authorization.RoleID
	statement   authorization.StatementID
	replacement authorization.RoleID
}

func (r *adminRewrite) key() string {
	if r.role != "" {
		return "role:" + string(r.role) + "\x00" + string(r.replacement)
	}
	return "statement:" + string(r.statement)
}

func (r *adminRewrite) roles() []authorization.RoleID {
	if r.role == "" {
		return nil
	}
	return []authorization.RoleID{r.role}
}

func (r *adminRewrite) statements() []authorization.StatementID {
	if r.statement == "" {
		return nil
	}
	return []authorization.StatementID{r.statement}
}

// apply returns the assignment with the removed ID detached or replaced,
// still sorted and free of duplicates.
func (r *adminRewrite) apply(a adminAssignment) adminAssignment {
	out := adminAssignment{roles: slices.Clone(a.roles), statements: slices.Clone(a.statements)}
	if r.role != "" {
		out.roles = slices.DeleteFunc(out.roles, func(id authorization.RoleID) bool { return id == r.role })
		if r.replacement != "" {
			out.roles = append(out.roles, r.replacement)
			slices.Sort(out.roles)
			out.roles = slices.Compact(out.roles)
		}
	} else {
		out.statements = slices.DeleteFunc(out.statements, func(id authorization.StatementID) bool { return id == r.statement })
	}
	return out
}

// RewriteRemovedAssignment rewrites up to Limit users whose direct assignment
// still holds an ID the catalog deleted. Each user is rewritten by its own
// role set command through this owner, so each gets the same policy decision,
// history row, audit record, lifecycle event and authority version advance as
// an administrator's role set. The actor must be allowed to set roles on each
// user and must hold any replacement role; removing the deleted ID itself is
// exempt from the no-escalation rule only while the catalog no longer has it.
//
// The catalog deletes the ID first; calls then drain the remaining users.
// Retrying after a failure is safe: a user's command is derived from the
// removed ID, the replacement, the catalog revision and that user's authority
// version, so a retry replays it. Every error return reports Remaining, so a
// caller never mistakes a stopped batch for a drained one. A definite Deny or Forbidden for one user is
// recorded in Refused and the batch moves on; any other failure stops the
// batch and is returned with the progress before it.
func (s *AdminRoleService) RewriteRemovedAssignment(ctx context.Context, r AdminRoleRewrite) (AdminRoleRewriteResult, error) {
	rewrite, err := newAdminRewrite(r)
	if s == nil || ctx == nil || err != nil || r.Limit < 1 || r.Limit > maxAdminRewriteBatch || r.AfterUserID != "" && !adminDirectoryID(string(r.AfterUserID)) {
		return AdminRoleRewriteResult{Next: r.AfterUserID, Remaining: true}, roleSetError(authorization.AdminUserRoleSetInvalidInput)
	}
	bounded, cancel := context.WithTimeout(ctx, s.config.Coordinator.MaximumDuration)
	defer cancel()
	rev, err := s.config.Catalog.CurrentRevision(bounded)
	if err != nil || rev == 0 {
		return AdminRoleRewriteResult{Next: r.AfterUserID, Remaining: true}, roleSetFailure(bounded, identity.UnavailableError{})
	}
	column, id := "role_ids", string(rewrite.role)
	if rewrite.role == "" {
		column, id = "statement_ids", string(rewrite.statement)
	}
	// column is one of two constants, never caller input.
	rows, err := s.pool.Raw().Query(bounded, `SELECT user_id FROM identity.user_role_assignments WHERE tenant_id=$1 AND `+column+` @> jsonb_build_array($2::text) AND user_id COLLATE "C" > $3 ORDER BY user_id COLLATE "C" LIMIT $4`, string(s.tenant), id, string(r.AfterUserID), r.Limit+1)
	if err != nil {
		return AdminRoleRewriteResult{Next: r.AfterUserID, Remaining: true}, roleSetFailure(bounded, err)
	}
	var users []identity.UserID
	for rows.Next() {
		var user string
		if err := rows.Scan(&user); err != nil {
			rows.Close()
			return AdminRoleRewriteResult{Next: r.AfterUserID, Remaining: true}, roleSetError(authorization.AdminUserRoleSetUnavailable)
		}
		users = append(users, identity.UserID(user))
	}
	rows.Close()
	if rows.Err() != nil {
		return AdminRoleRewriteResult{Next: r.AfterUserID, Remaining: true}, roleSetFailure(bounded, rows.Err())
	}
	out := AdminRoleRewriteResult{Next: r.AfterUserID, Remaining: len(users) > r.Limit}
	for _, user := range users[:min(len(users), r.Limit)] {
		version, _, before, err := s.readAssignment(bounded, user)
		if err != nil {
			out.Remaining = true
			return out, roleSetFailure(bounded, err)
		}
		after := rewrite.apply(before)
		key, err := s.rewriteKey(rewrite, rev, user, version)
		if err != nil {
			out.Remaining = true
			return out, roleSetError(authorization.AdminUserRoleSetUnavailable)
		}
		request := authorization.AdminUserRoleSetRequest{Actor: r.Actor, Target: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, RoleIDs: after.roles, PermissionIDs: after.statements, ExpectedVersion: version, IdempotencyKey: key}
		result, err := s.roleSet(bounded, request, rewrite, nil)
		var failure *authorization.AdminUserRoleSetError
		switch {
		case err == nil && result.Decision.Outcome == authorization.Allow:
			out.Rewritten++
		case err == nil || errors.As(err, &failure) && failure.Kind() == authorization.AdminUserRoleSetForbidden:
			// A definite denial for this user must not block the users after it.
			out.Refused = append(out.Refused, user)
		default:
			// Anything not definite, such as Unavailable or an unknown commit,
			// stops here; Next still names the last finished user and the
			// stopped user remains.
			out.Remaining = true
			return out, err
		}
		out.Next = user
	}
	return out, nil
}

func newAdminRewrite(r AdminRoleRewrite) (*adminRewrite, error) {
	invalid := identity.InvalidInputError{Field: "admin_role_rewrite"}
	switch {
	case r.RoleID != "" && r.StatementID == "":
		if _, err := authorization.NewRoleID(string(r.RoleID)); err != nil || r.RoleID == r.Replacement {
			return nil, invalid
		}
		if r.Replacement != "" {
			if _, err := authorization.NewRoleID(string(r.Replacement)); err != nil {
				return nil, invalid
			}
		}
		return &adminRewrite{role: r.RoleID, replacement: r.Replacement}, nil
	case r.StatementID != "" && r.RoleID == "" && r.Replacement == "":
		if _, err := authorization.NewStatementID(string(r.StatementID)); err != nil {
			return nil, invalid
		}
		return &adminRewrite{statement: r.StatementID}, nil
	default:
		return nil, invalid
	}
}

// rewriteKey derives the per-user idempotency key, so one rewrite of one user
// at one authority version is one original command.
func (s *AdminRoleService) rewriteKey(r *adminRewrite, rev authorization.Revision, user identity.UserID, version uint64) (authorization.IdempotencyKey, error) {
	mac := hmac.New(sha256.New, s.config.KeyAuthority[:])
	_, _ = mac.Write([]byte("identity.admin.user-role-set.rewrite.v1\x00"))
	for _, part := range []string{r.key(), strconv.FormatUint(uint64(rev), 10), string(user), strconv.FormatUint(version, 10)} {
		_, _ = mac.Write([]byte(strconv.Itoa(len(part))))
		_, _ = mac.Write([]byte{0})
		_, _ = mac.Write([]byte(part))
	}
	return authorization.NewIdempotencyKey([]byte(base64.RawURLEncoding.EncodeToString(mac.Sum(nil))))
}
