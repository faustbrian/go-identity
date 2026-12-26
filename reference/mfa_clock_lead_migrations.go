package reference

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5"
)

const (
	mfaClockLeadHistory            = "identity_session_mfa_clock_lead"
	mfaClockLeadRecordGuard        = "sessions.session_record_binding_clock_lead_v1"
	mfaClockLeadContinuationGuard  = "sessions.session_credential_continuation_clock_lead_v1"
	mfaClockLeadGuardConstraint    = "sessions.session_record_binding_clock_lead_guard_v1"
	sessionRecordConstraintPrefix  = "sessions.session_record_binding_"
	sessionContinuationGuardPrefix = "sessions.session_credential_continuation_"
)

// mfaClockLeadLastRecords are the record CHECKs sessionpg.MFAClockLeadMigrationSource
// may replace. mfaClockLeadStagedRecords may precede it only when OAuth MFA
// follows them.
var (
	mfaClockLeadLastRecords   = []string{"session_record_binding_oauth_mfa_v1", "session_record_binding_v9", "session_record_binding_passkey_mfa_v1", "session_record_binding_trusted_device_v1"}
	mfaClockLeadStagedRecords = []string{"session_record_binding_security_key_mfa_v1", "session_record_binding_phone_otp_mfa_v1", "session_record_binding_organization_mfa_password_v1", "session_record_binding_organization_mfa_factor_v1", "session_record_binding_password_mfa_v1"}
)

// sessionRecordSchema is the record-CHECK lineage one session schema's
// histories install, in catalog order.
type sessionRecordSchema struct {
	last          string
	v9, staged    bool
	stagedOrdered bool // OAuth MFA followed every staged record source
}

// sessionRecordSchemas reads each session schema's record lineage from the
// guards of the histories that install it.
func sessionRecordSchemas(catalog []migrationHistory) (map[string]*sessionRecordSchema, []string) {
	schemas := map[string]*sessionRecordSchema{}
	var order []string
	for _, history := range catalog {
		for _, guard := range history.guards {
			for _, constraint := range guard.constraints {
				if !strings.HasPrefix(constraint, sessionRecordConstraintPrefix) || constraint == mfaClockLeadRecordGuard || constraint == mfaClockLeadGuardConstraint {
					continue
				}
				s := schemas[guard.schema]
				if s == nil {
					s = &sessionRecordSchema{}
					schemas[guard.schema] = s
					order = append(order, guard.schema)
				}
				name := strings.TrimPrefix(constraint, "sessions.")
				s.last = name
				switch {
				case name == "session_record_binding_v9":
					s.v9 = true
				case slices.Contains(mfaClockLeadStagedRecords, name):
					s.staged, s.stagedOrdered = true, false
				case name == "session_record_binding_oauth_mfa_v1":
					s.stagedOrdered = true
				}
			}
		}
	}
	return schemas, order
}

// eligible reports the predecessor rule MFAClockLeadMigrationSource enforces
// at install time: v9 is installed, the last record source is OAuth MFA or,
// without it, v9, passkey MFA or trusted device, and any security-key, phone
// OTP, organization MFA password or staged password MFA source is followed by
// OAuth MFA.
func (s *sessionRecordSchema) eligible() bool {
	return s.v9 && slices.Contains(mfaClockLeadLastRecords, s.last) && (!s.staged || s.stagedOrdered && s.last == "session_record_binding_oauth_mfa_v1")
}

// mfaClockLeadMigrationCatalog appends the MFA clock lead after every history
// of the one session schema whose record lineage satisfies its predecessor
// rule. It runs last, so no record source follows it in the catalog. It is
// allocated above every shared identity/session/postgres version, so schema
// export orders it after the record histories. A catalog with no eligible
// schema is unchanged; two eligible schemas are refused rather than guessed.
//
// Once applied, the clock lead freezes that schema's MFA record lineage: its
// cutover drops or renames the record CHECKs every record source names as its
// predecessor, and there is no down migration. The applied clock lead stays
// in the catalog from its installed CHECK, whatever the current selection,
// so readiness keeps requiring it. A record history of that schema not yet
// fully applied (a session record feature enabled after the clock lead) is
// refused here with reference_mfa_clock_lead_frozen, before any SQL runs,
// instead of failing at its own migration.
func (s StoreSet) mfaClockLeadMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == mfaClockLeadHistory }) {
		return nil, identity.InvalidInputError{Field: "reference_mfa_clock_lead"}
	}
	installed, err := s.mfaClockLeadInstalledSchema(ctx)
	if err != nil {
		return nil, err
	}
	selected := installed
	if installed != "" {
		if err := s.requireFrozenRecordLineage(ctx, catalog, installed); err != nil {
			return nil, err
		}
	} else {
		schemas, order := sessionRecordSchemas(catalog)
		for _, schema := range order {
			record, ok := schemas[schema]
			if !ok {
				return nil, identity.InvalidInputError{Field: "reference_mfa_clock_lead"}
			}
			if !record.eligible() {
				continue
			}
			if selected != "" {
				return nil, identity.InvalidInputError{Field: "reference_mfa_clock_lead"}
			}
			selected = schema
		}
	}
	if selected == "" {
		return catalog, nil
	}
	steps, err := (sessionpg.MFAClockLeadMigrationSource{Schema: selected, Version: clockLeadVersionBase}).Load(ctx)
	if err != nil {
		return nil, err
	}
	h := migrationHistory{namespace: mfaClockLeadHistory, history: steps, owners: make(map[migrations.Version]ModuleID, len(steps)),
		guards: []migrationGuard{{version: clockLeadVersionBase, schema: selected, constraints: []string{mfaClockLeadRecordGuard, mfaClockLeadGuardConstraint}, readinessOnly: true}}}
	for _, step := range steps {
		h.owners[step.Version()] = "identity/session/postgres"
	}
	return append(catalog, h), nil
}

// mfaClockLeadInstalledSchema returns the session schema whose sessions table
// carries the applied clock-lead CHECK, or "" offline or when none does. Two
// such schemas are refused.
func (s StoreSet) mfaClockLeadInstalledSchema(ctx context.Context) (string, error) {
	if s.state == nil || s.state.pool == nil || s.state.pool.Raw() == nil {
		return "", nil
	}
	rows, err := s.state.pool.Raw().Query(ctx, `SELECT n.nspname FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE c.relname='sessions' AND k.conname='session_record_binding_clock_lead_v1' ORDER BY n.nspname`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var schemas []string
	for rows.Next() {
		var schema string
		if err := rows.Scan(&schema); err != nil {
			return "", err
		}
		schemas = append(schemas, schema)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if len(schemas) > 1 {
		return "", identity.InvalidInputError{Field: "reference_mfa_clock_lead"}
	}
	if len(schemas) == 0 {
		return "", nil
	}
	return schemas[0], nil
}

// requireFrozenRecordLineage refuses a catalog that would install a session
// record source in schema after the applied clock lead: every history naming
// a record CHECK of that schema must already be fully recorded in its ledger.
func (s StoreSet) requireFrozenRecordLineage(ctx context.Context, catalog []migrationHistory, schema string) error {
	for _, history := range catalog {
		if history.namespace == "" || !slices.ContainsFunc(history.guards, func(g migrationGuard) bool {
			return g.schema == schema && slices.ContainsFunc(g.constraints, func(c string) bool { return strings.HasPrefix(c, sessionRecordConstraintPrefix) })
		}) {
			continue
		}
		complete, err := s.historyRecorded(ctx, history)
		if err != nil {
			return err
		}
		if !complete {
			return identity.InvalidInputError{Field: "reference_mfa_clock_lead_frozen"}
		}
	}
	return nil
}

// mfaClockLeadCatalogSchema returns the session schema the catalog installs
// the MFA clock lead in, or "".
func mfaClockLeadCatalogSchema(catalog []migrationHistory) string {
	for _, history := range catalog {
		if history.namespace == mfaClockLeadHistory && len(history.guards) != 0 {
			return history.guards[0].schema
		}
	}
	return ""
}

// mfaClockLeadReadinessGuards requires the clock-lead pair in place of every
// record and continuation CHECK an earlier history of that schema names: the
// cutover drops or renames them. The clock lead's own guards stay unchanged.
func mfaClockLeadReadinessGuards(history migrationHistory, guards []migrationGuard, schema string) []migrationGuard {
	if schema == "" || history.namespace == mfaClockLeadHistory {
		return guards
	}
	guards = slices.Clone(guards)
	for i := range guards {
		if guards[i].schema != schema {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, constraint := range guards[i].constraints {
			switch {
			case strings.HasPrefix(constraint, sessionRecordConstraintPrefix):
				guards[i].constraints[j] = mfaClockLeadRecordGuard
			case strings.HasPrefix(constraint, sessionContinuationGuardPrefix):
				guards[i].constraints[j] = mfaClockLeadContinuationGuard
			}
		}
	}
	return guards
}

// requireMFAClockLeadSessionSchema checks the installed clock lead at
// readiness.
func requireMFAClockLeadSessionSchema(ctx context.Context, state *storeState, catalog []migrationHistory) (ReadinessCode, bool) {
	schema := mfaClockLeadCatalogSchema(catalog)
	if schema == "" {
		return "", true
	}
	return mfaClockLeadReadiness(sessionpg.RequireMFAClockLeadSessionSchema(ctx, state.pool, schema))
}

// mfaClockLeadReadiness classifies the clock-lead schema check. A replaced,
// missing or otherwise wrong clock-lead pair is a schema fault that an
// operator must repair (ForbiddenError, with or without
// ErrMFAClockLeadReplaced); only a failed read is unavailability. A clock lead
// stopped before its cutover (ErrMFAClockLeadIncomplete) is repaired by
// rerunning the clock-lead migration. ReadinessCode is one stable opaque
// label with no detail field, so it also reports schema_incompatible; the
// README's recovery text names the rerun.
func mfaClockLeadReadiness(err error) (ReadinessCode, bool) {
	var forbidden identity.ForbiddenError
	switch {
	case err == nil:
		return "", true
	case errors.Is(err, sessionpg.ErrMFAClockLeadIncomplete):
		return "schema_incompatible", false
	case errors.Is(err, sessionpg.ErrMFAClockLeadReplaced), errors.As(err, &forbidden):
		return "schema_incompatible", false
	default:
		return "schema_unavailable", false
	}
}

// historyRecorded reports whether every step of history is recorded in its
// native ledger. A missing ledger records nothing. A version beyond int64 does
// not fit the ledger's bigint and is refused with reference_migration_version
// before any query.
func (s StoreSet) historyRecorded(ctx context.Context, history migrationHistory) (bool, error) {
	versions := make([]int64, 0, len(history.history))
	for _, step := range history.history {
		version := step.Version()
		if version > math.MaxInt64 {
			return false, identity.InvalidInputError{Field: "reference_migration_version"}
		}
		versions = append(versions, int64(version))
	}
	var complete bool
	ledger := "golib_migrations_" + history.namespace
	err := s.state.pool.Raw().QueryRow(ctx, `SELECT pg_catalog.to_regclass('public.'||pg_catalog.quote_ident($1)) IS NOT NULL`, ledger).Scan(&complete)
	if err == nil && complete {
		err = s.state.pool.Raw().QueryRow(ctx, `SELECT count(DISTINCT version)=cardinality($1::bigint[]) FROM public.`+pgx.Identifier{ledger}.Sanitize()+` WHERE version=ANY($1::bigint[])`, versions).Scan(&complete)
	}
	return complete, err
}
