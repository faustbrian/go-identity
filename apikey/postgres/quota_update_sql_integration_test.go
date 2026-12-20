//go:build integration

package postgres

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestQuotaPriorCapacityReaderFailsClosedAfterReduction(t *testing.T) {
	ctx, db := quotaSQLDatabase(t)
	at := time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)
	if _, err := db.Exec(ctx, `INSERT INTO identity_api_keys.quotas VALUES('tenant','config','key',7200000000,3600000000,$1)`, at); err != nil {
		t.Fatal(err)
	}
	args := []any{"tenant", "config", "key", "5", "3600000000", "1", "1", at}
	var debited bool
	var remaining int64
	if err := db.QueryRow(ctx, debitQuotaSQL, args...).Scan(&debited, &remaining); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("old configured-capacity debit accepted reduced state", err)
	}
	args[3] = "2"
	if err := db.QueryRow(ctx, debitQuotaSQL, args...).Scan(&debited, &remaining); err != nil || !debited || remaining != 0 {
		t.Fatal("exact reduced policy did not debit existing allowance", err)
	}
}
