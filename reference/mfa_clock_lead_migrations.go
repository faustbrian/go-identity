package reference

import (
	"context"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

const mfaClockLeadHistory = "identity_session_mfa_clock_lead"

// mfaClockLeadPredecessors are the record CHECKs carrying a password,
// passkey or recovery primary whose application-stamped proof the database
// stamped factor follows.
var mfaClockLeadPredecessors = []string{
	"session_record_binding_v7",
	"session_record_binding_v8",
	"session_record_binding_v9",
	"session_record_binding_passkey_mfa_v1",
	"session_record_binding_trusted_device_v1",
}

// mfaClockLeadMigrationCatalog appends the clock-lead swap after every
// history that replaces the session record CHECK. It selects the last record
// CHECK the catalog installs; a catalog without an MFA primary record keeps
// its history unchanged. Two session schemas with MFA records are refused
// rather than guessed.
func mfaClockLeadMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	last := map[string]string{}
	for _, history := range catalog {
		if history.namespace == mfaClockLeadHistory {
			return nil, identity.InvalidInputError{Field: "reference_mfa_clock_lead"}
		}
		for _, guard := range history.guards {
			if _, seen := last[guard.schema]; !seen {
				last[guard.schema], _ = sessionRecordPredecessors(catalog, guard.schema)
			}
		}
	}
	schema, previous := "", ""
	for s, constraint := range last {
		if !slices.Contains(mfaClockLeadPredecessors, constraint) {
			continue
		}
		if schema != "" {
			return nil, identity.InvalidInputError{Field: "reference_mfa_clock_lead"}
		}
		schema, previous = s, constraint
	}
	if schema == "" {
		return catalog, nil
	}
	history, err := (sessionpg.MFAClockLeadMigrationSource{Schema: schema, Version: 1, PreviousConstraint: previous}).Load(ctx)
	if err != nil {
		return nil, err
	}
	owner := ModuleID("identity/session/postgres")
	return append(catalog, migrationHistory{namespace: mfaClockLeadHistory, history: history,
		owners: map[migrations.Version]ModuleID{1: owner, 2: owner, 3: owner},
		guards: []migrationGuard{{version: 1, schema: schema, constraints: []string{"sessions.session_record_binding_clock_lead_v1"}}}}), nil
}

func mfaClockLeadCatalogSchema(catalog []migrationHistory) string {
	for _, history := range catalog {
		if history.namespace == mfaClockLeadHistory && len(history.guards) != 0 {
			return history.guards[0].schema
		}
	}
	return ""
}

// mfaClockLeadReadinessGuards requires the replacement in place of the record
// CHECK its cutover dropped. Collision and historical guards stay unchanged.
func mfaClockLeadReadinessGuards(guards []migrationGuard, schema string) []migrationGuard {
	if schema == "" {
		return guards
	}
	guards = slices.Clone(guards)
	for i := range guards {
		if guards[i].schema != schema {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, constraint := range guards[i].constraints {
			if slices.Contains(mfaClockLeadPredecessors, strings.TrimPrefix(constraint, "sessions.")) && strings.HasPrefix(constraint, "sessions.") {
				guards[i].constraints[j] = "sessions.session_record_binding_clock_lead_v1"
			}
		}
	}
	return guards
}

const mfaClockLeadRecordGuard = "sessions.session_record_binding_clock_lead_v1"

// sessionRecordPredecessors returns the last record and continuation CHECKs
// the catalog installs in schema before any clock-lead successor. Histories
// appended after the clock lead name its CHECK; skipping it keeps every
// already-applied history's inputs, and so its checksum, unchanged.
func sessionRecordPredecessors(catalog []migrationHistory, schema string) (record, continuation string) {
	for _, history := range catalog {
		for _, guard := range history.guards {
			if guard.schema != schema {
				continue
			}
			for _, constraint := range guard.constraints {
				switch {
				case constraint == mfaClockLeadRecordGuard:
				case strings.HasPrefix(constraint, "sessions.session_record_binding_"):
					record = strings.TrimPrefix(constraint, "sessions.")
				case strings.HasPrefix(constraint, "sessions.session_credential_continuation_"):
					continuation = strings.TrimPrefix(constraint, "sessions.")
				}
			}
		}
	}
	return record, continuation
}

// mfaClockLeadSuccessor reports whether namespace must append to an installed
// clock-lead record CHECK instead of the predecessor its original history
// names: the clock lead is installed in schema and namespace has no applied
// version yet. An applied namespace keeps its original SQL and checksum.
func (s StoreSet) mfaClockLeadSuccessor(ctx context.Context, schema, namespace string) (bool, error) {
	if s.state == nil || s.state.pool == nil || s.state.pool.Raw() == nil {
		return false, nil
	}
	var installed, applied bool
	err := s.state.pool.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
  WHERE n.nspname=$1 AND c.relname='sessions' AND k.conname='session_record_binding_clock_lead_v1' AND k.convalidated),
 pg_catalog.to_regclass('public.golib_migrations_' || $2) IS NOT NULL`, schema, namespace).Scan(&installed, &applied)
	if err != nil || !installed || !applied {
		return installed && !applied, err
	}
	err = s.state.pool.Raw().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.`+pgx.Identifier{"golib_migrations_" + namespace}.Sanitize()+` WHERE version=1)`).Scan(&applied)
	return !applied, err
}

// withMFAClockLeadSuccessor reloads the just-appended record history named
// namespace in clock-lead successor mode when mfaClockLeadSuccessor selects
// it, and points its record guard at the retained clock-lead CHECK. Other
// histories, and any already-applied one, keep their original SQL.
func (s StoreSet) withMFAClockLeadSuccessor(ctx context.Context, catalog []migrationHistory, schema, namespace string, load func() ([]migrations.Migration, error)) ([]migrationHistory, error) {
	index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == namespace })
	if index < 0 {
		return nil, identity.InvalidInputError{Field: "reference_mfa_clock_lead"}
	}
	lead, err := s.mfaClockLeadSuccessor(ctx, schema, namespace)
	if err != nil || !lead {
		return catalog, err
	}
	history, err := load()
	if err != nil {
		return nil, err
	}
	catalog = slices.Clone(catalog)
	h := catalog[index]
	h.history = history
	h.guards = slices.Clone(h.guards)
	for i := range h.guards {
		h.guards[i].constraints = slices.Clone(h.guards[i].constraints)
		for j, constraint := range h.guards[i].constraints {
			if strings.HasPrefix(constraint, "sessions.session_record_binding_") {
				h.guards[i].constraints[j] = mfaClockLeadRecordGuard
			}
		}
	}
	catalog[index] = h
	return catalog, nil
}
