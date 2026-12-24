package passwordpostgres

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

// consumptionUnlistedProbe is a purpose no history ever admits.
const consumptionUnlistedProbe = "identity.consumption.unlisted-probe"

// RequireConsumptionPurposes checks at readiness that the live, validated
// reauthentication_consumption_complete guard in schema keeps the native
// tuple shape and admits every purpose in purposes. It probes the guard's
// expression on an empty temporary table inside a transaction that is always
// rolled back; no stored record is read or written. A missing or unvalidated
// guard, a lost shape or an unadmitted purpose is ForbiddenError, so a native
// history applied after a runtime purpose cannot silently drop it. Database
// failure is UnavailableError.
//
// The probe creates a temporary table, so pool must reach a writable primary;
// a read-only replica reports UnavailableError. When readiness refuses after
// a native fixed-list history replaced the guard, apply each dropped runtime
// purpose again as a new ConsumptionPurposeMigrationSource history under a
// fresh namespace after that native step; its add step widens the current
// guard again, and readiness then passes.
func RequireConsumptionPurposes(ctx context.Context, pool *database.Pool, schema string, purposes []string) error {
	if ctx == nil || pool == nil || pool.Raw() == nil || schema == "" || len(purposes) == 0 {
		return identity.InvalidInputError{Field: "password_consumption_purposes"}
	}
	for _, purpose := range purposes {
		if purpose == "" || purpose == consumptionUnlistedProbe {
			return identity.InvalidInputError{Field: "password_consumption_purposes"}
		}
	}
	tx, err := pool.Raw().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return identity.UnavailableError{}
	}
	defer func() {
		//glippy:ignore context/no-background -- release the readiness probe transaction even after caller cancellation.
		bounded, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer stop()
		_ = tx.Rollback(bounded)
	}()
	var guard string
	err = tx.QueryRow(ctx, `SELECT pg_catalog.pg_get_expr(c.conbin,c.conrelid) FROM pg_catalog.pg_constraint c
 WHERE c.conrelid=pg_catalog.to_regclass($1) AND c.conname='reauthentication_consumption_complete' AND c.contype='c' AND c.convalidated`,
		pgx.Identifier{schema, "reauthentication_records"}.Sanitize()).Scan(&guard)
	if errors.Is(err, pgx.ErrNoRows) {
		return identity.ForbiddenError{}
	}
	if err != nil {
		return identity.UnavailableError{}
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`CREATE TEMP TABLE identity_password_consumption_readiness (consumed_command_id bytea, consumed_purpose text COLLATE "C", consumed_at timestamptz, CONSTRAINT live CHECK (%s)) ON COMMIT DROP`, guard)); err != nil {
		if pgError := new(pgconn.PgError); errors.As(err, &pgError) && pgError.Code == "42703" {
			return identity.ForbiddenError{}
		}
		return identity.UnavailableError{}
	}
	admits := func(id, purpose, at any) (bool, error) {
		if _, err := tx.Exec(ctx, `SAVEPOINT identity_password_consumption_probe`); err != nil {
			return false, err
		}
		_, insert := tx.Exec(ctx, `INSERT INTO identity_password_consumption_readiness VALUES (decode($1,'hex'),$2,$3::timestamptz)`, id, purpose, at)
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT identity_password_consumption_probe`); err != nil {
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
	const id, at = "000102030405060708090a0b0c0d0e0f", "2026-01-01 00:00:00+00"
	if ok, err := admits(nil, nil, nil); err != nil {
		return identity.UnavailableError{}
	} else if !ok {
		return identity.ForbiddenError{}
	}
	rejected := []struct{ id, purpose, at any }{{nil, "identity.password.change", at}, {id[:30], "identity.password.change", at}, {id, "identity.password.change", "infinity"}, {id, nil, at}, {id, consumptionUnlistedProbe, at}}
	for _, tuple := range rejected {
		ok, err := admits(tuple.id, tuple.purpose, tuple.at)
		if err != nil {
			return identity.UnavailableError{}
		}
		if ok {
			return identity.ForbiddenError{}
		}
	}
	for _, purpose := range purposes {
		ok, err := admits(id, purpose, at)
		if err != nil {
			return identity.UnavailableError{}
		}
		if !ok {
			return identity.ForbiddenError{}
		}
	}
	return nil
}
