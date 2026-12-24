package reference

import (
	"context"
	"errors"
	"slices"
	"strings"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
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
	mfaClockLeadStagedRecords = []string{"session_record_binding_security_key_mfa_v1", "session_record_binding_phone_otp_mfa_v1", "session_record_binding_organization_mfa_password_v1", "session_record_binding_password_mfa_v1"}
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
func mfaClockLeadMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	if slices.ContainsFunc(catalog, func(h migrationHistory) bool { return h.namespace == mfaClockLeadHistory }) {
		return nil, identity.InvalidInputError{Field: "reference_mfa_clock_lead"}
	}
	schemas, order := sessionRecordSchemas(catalog)
	selected := ""
	for _, schema := range order {
		if !schemas[schema].eligible() {
			continue
		}
		if selected != "" {
			return nil, identity.InvalidInputError{Field: "reference_mfa_clock_lead"}
		}
		selected = schema
	}
	if selected == "" {
		return catalog, nil
	}
	steps, err := (sessionpg.MFAClockLeadMigrationSource{Schema: selected, Version: clockLeadVersionBase}).Load(ctx)
	if err != nil {
		return nil, err
	}
	h := migrationHistory{namespace: mfaClockLeadHistory, history: steps, owners: make(map[migrations.Version]ModuleID, len(steps)),
		guards: []migrationGuard{{version: clockLeadVersionBase, schema: selected, constraints: []string{mfaClockLeadRecordGuard, mfaClockLeadGuardConstraint}}}}
	for _, step := range steps {
		h.owners[step.Version()] = "identity/session/postgres"
	}
	return append(catalog, h), nil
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
// ErrMFAClockLeadReplaced); only a failed read is unavailability.
func mfaClockLeadReadiness(err error) (ReadinessCode, bool) {
	var forbidden identity.ForbiddenError
	switch {
	case err == nil:
		return "", true
	case errors.Is(err, sessionpg.ErrMFAClockLeadReplaced), errors.As(err, &forbidden):
		return "schema_incompatible", false
	default:
		return "schema_unavailable", false
	}
}
