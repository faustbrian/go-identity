package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// consumerOwnerUnlistedProbe is a consumer no history ever admits.
const consumerOwnerUnlistedProbe = "identity/unlisted-probe"

// RequireUserAnonymizeConsumerOwners checks at readiness that the live,
// validated owner-application allowance admits every frozen anonymization
// consumer and nothing else it probes. A session, cache, locale or MFA source
// applied after UserAnonymizeConsumerOwnerMigrationSource narrows it; that is
// ForbiddenError, so settlement never runs on an allowance that refuses some
// consumer's application. The probe evaluates the allowance on an empty
// temporary table inside a transaction that is always rolled back, so pool
// must reach a writable primary. A missing allowance, table or schema is
// ForbiddenError; any other database failure is UnavailableError.
func RequireUserAnonymizeConsumerOwners(ctx context.Context, pool *database.Pool) error {
	if ctx == nil || pool == nil || pool.Raw() == nil {
		return identity.InvalidInputError{Field: "user_anonymize_consumer_owners"}
	}
	tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return identity.UnavailableError{}
	}
	defer func() {
		//glippy:ignore context/no-background -- release the owner readiness probe transaction even after caller cancellation.
		bounded, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(bounded)
	}()
	var allowance string
	err = tx.QueryRow(ctx, `SELECT pg_catalog.pg_get_expr(conbin,conrelid) FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.user_anonymize_consumer_applications'::pg_catalog.regclass
 AND conname='user_anonymize_consumer_applications_supported_owner' AND contype='c' AND convalidated`).Scan(&allowance)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ForbiddenError{}
	}
	if pgError := new(pgconn.PgError); errors.As(err, &pgError) && (pgError.Code == "42P01" || pgError.Code == "3F000") {
		// A missing table or schema means the history was never installed.
		return identity.ForbiddenError{}
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`CREATE TEMP TABLE identity_user_anonymize_owner_readiness (consumer_id text COLLATE "C", CONSTRAINT live CHECK (%s)) ON COMMIT DROP`, allowance)); err != nil {
		if pgError := new(pgconn.PgError); errors.As(err, &pgError) && pgError.Code == "42703" {
			return identity.ForbiddenError{}
		}
		return identity.UnavailableError{}
	}
	admits := func(consumer string) (bool, error) {
		if _, err := tx.Exec(ctx, `SAVEPOINT identity_user_anonymize_owner_probe`); err != nil {
			return false, err
		}
		_, insert := tx.Exec(ctx, `INSERT INTO identity_user_anonymize_owner_readiness VALUES ($1)`, consumer)
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT identity_user_anonymize_owner_probe`); err != nil {
			return false, err
		}
		if insert == nil {
			return true, nil
		}
		if pgError := new(pgconn.PgError); errors.As(insert, &pgError) && pgError.Code == "23514" {
			return false, nil
		}
		return false, insert
	}
	if ok, err := admits(consumerOwnerUnlistedProbe); err != nil {
		return identity.UnavailableError{}
	} else if ok {
		return identity.ForbiddenError{}
	}
	for _, consumer := range identity.UserAnonymizeConsumers() {
		ok, err := admits(consumer)
		if err != nil {
			return identity.UnavailableError{}
		}
		if !ok {
			return identity.ForbiddenError{}
		}
	}
	return nil
}
