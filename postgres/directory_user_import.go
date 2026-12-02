package postgres

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
)

type directoryUserImportEffect struct {
	user            identity.User
	expectedVersion uint64
	receipt         identity.DirectoryUserImportReceipt
}

func (r *Repository) applyDirectoryUserImport(ctx context.Context, w Work, command identity.Command) (directoryUserImportEffect, error) {
	if r == nil || ctx == nil || w.usable() != nil || w.state.execution == nil {
		return directoryUserImportEffect{}, invalidWork()
	}
	e := w.state.execution
	spec, ok := command.ImportDirectoryUser()
	if !ok || spec.Binding != w.state.binding || w.state.directoryUserImport != nil {
		return directoryUserImportEffect{}, w.fail(ctx, invalidWork())
	}
	enlisted := false
	for _, entry := range e.reservation.plan.contributors {
		if entry.descriptor.Owner == "identity/postgres" && entry.contributor == r {
			enlisted = true
		}
	}
	claim, err := prepareClaim(command, e.coordinator.keys.retained[e.coordinator.keys.current])
	if !enlisted || err != nil || !bytes.Equal(claim.canonical, e.reservation.request.canonical) {
		return directoryUserImportEffect{}, w.fail(ctx, invalidWork())
	}
	a, b := spec.Authority, spec.Binding
	if err := w.requireActiveDirectoryAuthority(ctx, b, DirectoryAuthorityAdmission{
		Query:         DirectoryAuthorityQuery{GlobalAuthorityID: a.GlobalID, TenantID: b.TenantID},
		GlobalVersion: a.GlobalVersion, TenantVersion: a.TenantVersion,
	}); err != nil {
		return directoryUserImportEffect{}, err
	}
	if err := authority.RequireAuthority(ctx, w, authority.AuthorityScope{
		TenantID: authorization.TenantID(b.TenantID), PolicyNamespace: a.ActorPolicyNamespace, SubjectID: authorization.SubjectID(b.ActorID),
	}, a.ActorVersion, time.Minute); err != nil {
		if errors.Is(err, authority.ErrAuthorityDenied) {
			err = identity.ForbiddenError{}
		} else if errors.Is(err, authority.ErrInvalidAuthority) {
			err = invalidWork()
		}
		return directoryUserImportEffect{}, w.fail(ctx, err)
	}
	result, err := persistDirectoryUserImport(ctx, w, spec.Snapshot, spec.ExpectedUserVersion)
	if err != nil {
		if directoryImportConflict(err) {
			// Poison Work with the generic class; return the private reason
			// only if the service subsequently proves the abort committed.
			var conflict identity.ConflictError
			if errors.As(w.fail(ctx, identity.ConflictError{}), &conflict) {
				return directoryUserImportEffect{}, err
			}
		}
		return directoryUserImportEffect{}, w.fail(ctx, err)
	}
	w.state.directoryUserImport = &result
	return result, nil
}

func persistDirectoryUserImport(ctx context.Context, w Work, incoming identity.DirectoryUserImportSnapshot, expectedUserVersion uint64) (directoryUserImportEffect, error) {
	tenant, source, external, id := string(incoming.TenantID), string(incoming.SourceID), string(incoming.ExternalID), string(incoming.UserID)
	current := incoming
	var currentID, sourceVersion string
	var sourceState int16
	exists, err := readDirectoryImportRow(ctx, w, `SELECT user_id::text,source_version::text,source_state
FROM identity.directory_user_imports WHERE tenant_id=$1 AND source_id=$2 AND external_id=$3 FOR UPDATE`,
		[]any{tenant, source, external}, &currentID, &sourceVersion, &sourceState)
	if err != nil {
		return directoryUserImportEffect{}, err
	}
	var prior *identity.DirectoryUserImportSnapshot
	if exists {
		version, err := strconv.ParseUint(sourceVersion, 10, 64)
		if err != nil {
			return directoryUserImportEffect{}, identity.UnavailableError{}
		}
		current.UserID, current.SourceVersion, current.State = identity.UserID(currentID), version, identity.DirectoryUserSourceState(sourceState)
		prior = &current
	}
	disposition, err := identity.PlanDirectoryUserImport(prior, incoming)
	if err != nil {
		return directoryUserImportEffect{}, err
	}
	user := identity.User{TenantID: incoming.TenantID, ID: incoming.UserID}
	var status, userVersion string
	hasUser, err := readDirectoryImportRow(ctx, w, `SELECT status::text,version::text FROM identity.users
WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, []any{tenant, id}, &status, &userVersion)
	if err != nil {
		return directoryUserImportEffect{}, err
	}
	var expected uint64
	if hasUser {
		// An unrelated local identity is never adopted merely because its ID matches.
		if !exists {
			return directoryUserImportEffect{}, identity.ErrDirectoryUserImportConflict
		}
		expected, err = strconv.ParseUint(userVersion, 10, 64)
		user.Version, user.Status = expected, identity.Status(status)
		if err != nil || user.Validate(incoming.TenantID) != nil {
			return directoryUserImportEffect{}, identity.UnavailableError{}
		}
		if expected != expectedUserVersion {
			return directoryUserImportEffect{}, identity.ErrDirectoryUserImportStale
		}
		if incoming.State == identity.DirectoryUserSourcePresent && user.Status != identity.StatusActive ||
			incoming.State == identity.DirectoryUserSourceTombstone && user.Status != identity.StatusDeleted && user.Status != identity.StatusAnonymized {
			return directoryUserImportEffect{}, identity.ErrDirectoryUserImportTerminal
		}
	} else {
		if exists {
			return directoryUserImportEffect{}, identity.UnavailableError{}
		}
		if expectedUserVersion != 0 {
			return directoryUserImportEffect{}, identity.ErrDirectoryUserImportStale
		}
		user.Version, user.Status = 1, identity.StatusActive
		if incoming.State == identity.DirectoryUserSourceTombstone {
			user.Status = identity.StatusDeleted
		}
		count, err := w.Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
VALUES($1,$2,$3,1) ON CONFLICT(tenant_id,user_id) DO NOTHING`, tenant, id, string(user.Status))
		if err != nil {
			return directoryUserImportEffect{}, err
		}
		if count != 1 {
			return directoryUserImportEffect{}, identity.ErrDirectoryUserImportConflict
		}
	}
	switch disposition {
	case identity.DirectoryUserImportInsert:
		count, err := w.Exec(ctx, `INSERT INTO identity.directory_user_imports
(tenant_id,source_id,external_id,user_id,source_version,source_state) VALUES($1,$2,$3,$4,$5::text::numeric,$6)
ON CONFLICT DO NOTHING`, tenant, source, external, id, strconv.FormatUint(incoming.SourceVersion, 10), int16(incoming.State))
		if err != nil {
			return directoryUserImportEffect{}, err
		}
		if count != 1 {
			return directoryUserImportEffect{}, identity.ErrDirectoryUserImportConflict
		}
	case identity.DirectoryUserImportAdvance:
		count, err := w.Exec(ctx, `UPDATE identity.directory_user_imports SET source_version=$4::text::numeric,source_state=$5
WHERE tenant_id=$1 AND source_id=$2 AND external_id=$3`, tenant, source, external, strconv.FormatUint(incoming.SourceVersion, 10), int16(incoming.State))
		if err != nil {
			return directoryUserImportEffect{}, err
		}
		if count != 1 {
			return directoryUserImportEffect{}, identity.UnavailableError{}
		}
	}
	return directoryUserImportEffect{user: user, expectedVersion: expected,
		receipt: identity.DirectoryUserImportReceipt{SourceVersion: incoming.SourceVersion, State: incoming.State, Disposition: disposition}}, nil
}

func readDirectoryImportRow(ctx context.Context, w Work, query string, args []any, dest ...any) (bool, error) {
	rows, err := w.Query(ctx, query, args...)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return false, rows.Err()
	}
	if err := rows.Scan(dest...); err != nil {
		return false, err
	}
	if rows.Next() {
		return false, identity.UnavailableError{}
	}
	return true, rows.Err()
}
