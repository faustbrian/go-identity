package mfapostgres

import (
	"context"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
)

// continuationKernelColumns are the identity.commands columns every
// continuation read and completion fence references through
// continuationOriginLiveSQL, keyed to the kernel history that adds them:
// terminal_class by the kernel terminal schema, preparation_ciphertext and
// preparation_ciphertext_generation by the kernel PreparationMigrationSource.
var continuationKernelColumns = []string{"preparation_ciphertext", "preparation_ciphertext_generation", "terminal_class"}

// ContinuationKernelSchemaError is the startup refusal of a composition whose
// kernel command journal lacks history the continuation reader and completion
// fences require. Missing names the absent identity.commands columns, sorted;
// install the kernel terminal schema and PreparationMigrationSource to add
// them. It never carries data.
type ContinuationKernelSchemaError struct{ Missing []string }

func (e ContinuationKernelSchemaError) Error() string {
	return "mfa continuation requires kernel command columns: " + strings.Join(e.Missing, ", ")
}

// RequireContinuationKernelSchema is the startup readiness check for
// ContinuationReader and every continuation completion fence (TOTP, OTP,
// recovery-code and security-key). Each reads identity.commands terminal and
// preparation columns for every origin, so a composition without the kernel
// terminal schema and PreparationMigrationSource cannot read or complete any
// continuation. Absent columns return ContinuationKernelSchemaError naming
// them, a failed read UnavailableError; either must stop startup rather than
// surface as request-time unavailability. It reads catalog metadata only,
// through the borrowed pool within the caller's deadline.
func RequireContinuationKernelSchema(ctx context.Context, pool *database.Pool) error {
	if ctx == nil || pool == nil || pool.Raw() == nil {
		return invalidAuthority()
	}
	if err := identity.CallerCause(ctx); err != nil {
		return err
	}
	rows, err := pool.Raw().Query(ctx, `SELECT a.attname::text FROM pg_catalog.pg_attribute a
WHERE a.attrelid=pg_catalog.to_regclass('identity.commands') AND a.attnum>0 AND NOT a.attisdropped AND a.attname = ANY($1::text[])`, continuationKernelColumns)
	if err != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		return identity.UnavailableError{}
	}
	defer rows.Close()
	var present []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return identity.UnavailableError{}
		}
		present = append(present, name)
	}
	if rows.Err() != nil {
		if cause := identity.CallerCause(ctx); cause != nil {
			return cause
		}
		return identity.UnavailableError{}
	}
	var missing []string
	for _, column := range continuationKernelColumns {
		if !slices.Contains(present, column) {
			missing = append(missing, column)
		}
	}
	if len(missing) != 0 {
		return ContinuationKernelSchemaError{Missing: missing}
	}
	return nil
}
