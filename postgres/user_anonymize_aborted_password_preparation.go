package postgres

import (
	"context"
	"slices"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func abortedPasswordPreparationPurpose(purpose string) bool {
	return slices.Contains(abortedPasswordPreparationPurposes(), purpose)
}

const abortedPasswordPreparationEnabledSQL = `SELECT pg_catalog.to_regprocedure('identity.aborted_password_preparation_erasure()') IS NOT NULL`

// RequireAbortedPasswordPreparationErasure refuses a composition that sets
// CoordinatorConfig.EraseAbortedPasswordPreparations while
// UserAnonymizeAbortedPasswordPreparationMigrationSource's exemption is not
// live: the exemption function is missing or its source differs from this
// release's, or the preparation guard trigger no longer calls it (a later
// migration replaced the guard without carrying it). Each is a
// ForbiddenError; a failed read is unavailable.
func RequireAbortedPasswordPreparationErasure(ctx context.Context, pool *database.Pool) error {
	if ctx == nil || pool == nil {
		return identity.InvalidInputError{Field: "aborted_password_preparation_erasure"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var source, called bool
	if err := pool.Raw().QueryRow(call, abortedPasswordPreparationLiveSQL, abortedPasswordPreparationExemptSource()).Scan(&source, &called); err != nil || call.Err() != nil {
		return readFailure(call, err)
	}
	if !source || !called {
		return identity.ForbiddenError{}
	}
	return nil
}

const abortedPasswordPreparationLiveSQL = `WITH f AS (SELECT p.oid,p.prosrc FROM pg_catalog.pg_proc p
 WHERE p.oid=pg_catalog.to_regprocedure('identity.aborted_password_preparation_exempt(identity.commands,identity.commands)'))
SELECT COALESCE((SELECT prosrc=$1 FROM f),false),
 EXISTS (SELECT 1 FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_depend d
  ON d.classid='pg_catalog.pg_trigger'::pg_catalog.regclass AND d.objid=t.oid
  AND d.refclassid='pg_catalog.pg_proc'::pg_catalog.regclass AND d.refobjid=(SELECT oid FROM f)
  WHERE t.tgrelid='identity.commands'::pg_catalog.regclass AND t.tgname='identity_command_preparation_immutable' AND NOT t.tgisinternal)`

// RetireAbortedPasswordPreparations clears the retained preparation of at
// most limit (1..1000) already aborted reset, phone reset, email-OTP reset
// completion and admin password set commands in tenant, which ended before
// UserAnonymizePasswordRetainedPreparationIndexMigrationSource and
// UserAnonymizeAbortedPasswordPreparationMigrationSource were installed.
// It changes nothing else and returns how many rows it cleared; repeat
// until it returns fewer than limit. The caller owns a finite primary
// transaction and commits it; every error requires rollback.
func RetireAbortedPasswordPreparations(ctx context.Context, tx pgx.Tx, tenant identity.TenantID, limit int) (int, error) {
	if ctx == nil || tx == nil || tenant == "" || limit < 1 || limit > 1000 {
		return 0, identity.InvalidInputError{Field: "aborted_password_preparation_retirement"}
	}
	if _, finite := ctx.Deadline(); !finite {
		return 0, identity.InvalidInputError{Field: "aborted_password_preparation_retirement"}
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var enabled bool
	if err := tx.QueryRow(call, abortedPasswordPreparationEnabledSQL).Scan(&enabled); err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	if !enabled {
		return 0, identity.UnavailableError{}
	}
	tag, err := tx.Exec(call, retireAbortedPasswordPreparationsSQL, string(tenant), abortedPasswordPreparationPurposes(), limit)
	if err != nil || call.Err() != nil {
		return 0, readFailure(call, err)
	}
	return int(tag.RowsAffected()), nil
}

const retireAbortedPasswordPreparationsSQL = `UPDATE identity.commands c
 SET preparation_ciphertext=NULL,preparation_ciphertext_generation=NULL
 FROM (SELECT tenant_id,purpose,command_id FROM identity.commands
  WHERE tenant_id=$1 AND purpose=ANY($2::text[]) AND preparation_ciphertext IS NOT NULL AND state='aborted'
  ORDER BY purpose,command_id LIMIT $3 FOR UPDATE SKIP LOCKED) r
 WHERE (c.tenant_id,c.purpose,c.command_id)=(r.tenant_id,r.purpose,r.command_id)`
