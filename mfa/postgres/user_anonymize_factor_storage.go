package mfapostgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type userAnonymizeFactorTable uint8

const (
	userAnonymizeTOTPFactorTable userAnonymizeFactorTable = iota + 1
	userAnonymizeOTPFactorTable
)

func userAnonymizeFactorHasLabel(ctx context.Context, tx pgx.Tx, table userAnonymizeFactorTable) (bool, error) {
	var lock, readShape string
	switch table {
	case userAnonymizeTOTPFactorTable:
		lock = `SELECT factor_id FROM identity_mfa.totp_factors LIMIT 0`
		readShape = `SELECT pg_catalog.to_jsonb(pg_catalog.jsonb_populate_record(NULL::identity_mfa.totp_factors,'{}'::jsonb)) ? 'label'`
	case userAnonymizeOTPFactorTable:
		lock = `SELECT factor_id FROM identity_mfa.otp_factors LIMIT 0`
		readShape = `SELECT pg_catalog.to_jsonb(pg_catalog.jsonb_populate_record(NULL::identity_mfa.otp_factors,'{}'::jsonb)) ? 'label'`
	default:
		return false, identity.InvalidInputError{Field: "user_anonymize_factor_table"}
	}
	// Management adds the label with ALTER TABLE. The zero-row SELECT holds
	// a relation lock that fences this DDL without reading factor rows or
	// requiring privileges beyond those of the native page query.
	if _, err := tx.Exec(ctx, lock); err != nil {
		return false, err
	}
	// Inspect an empty row of the live type, not a held user's factor data or
	// the caller's possibly older MVCC snapshot of pg_catalog.pg_attribute.
	var hasLabel bool
	if err := tx.QueryRow(ctx, readShape).Scan(&hasLabel); err != nil {
		return false, err
	}
	return hasLabel, nil
}
