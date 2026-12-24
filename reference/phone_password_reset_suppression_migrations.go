package reference

import (
	"cmp"
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// Phone reset suppression extends the request-key mapping and the risk
// issued-evidence table in their own permanent ledgers. The kernel steps
// follow the provenance and cutoff histories; the index step is concurrent,
// so its ledger is native-only. The risk steps follow the shared risk base.
const (
	// PhonePasswordResetSuppressionMigrationNamespace is the native-only
	// ledger of the request-key suppression marker, its validation and its
	// concurrent historical-input index.
	PhonePasswordResetSuppressionMigrationNamespace = "identity_phone_reset_request_suppression"
	phoneResetSuppressionHistory                    = PhonePasswordResetSuppressionMigrationNamespace
	phoneResetSuppressionVersion                    = 5400
	riskEvidenceSuppressionHistory                  = "identity_risk_issued_evidence_suppression"
	riskEvidenceSuppressionVersion                  = 5410
	phoneResetSuppressionMarkerTable                = "request_key_mappings"
)

// PhonePasswordResetSuppressionMigrationSource returns the native-only
// suppression history when phone reset Suppression is selected. Apply it in
// PhonePasswordResetSuppressionMigrationNamespace with the native runner after
// the Reference transactional plan and the user-anonymization phone reset
// historical-input retirement history; the risk suppression steps run in the
// Reference plan. Startup refuses until both are installed.
func (s StoreSet) PhonePasswordResetSuppressionMigrationSource(ctx context.Context) (migrations.Source, error) {
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "reference_phone_password_reset_suppression_migrations"}
	}
	if s.state == nil {
		return nil, identity.UnavailableError{}
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	f := s.state.features
	if s.state.closed || f == nil || f.phonePasswordReset == nil || !f.phonePasswordReset.suppression {
		return nil, identity.UnavailableError{}
	}
	catalog, err := s.migrationCatalog(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range catalog {
		if h.namespace == phoneResetSuppressionHistory {
			return fixedMigrationSource(slices.Clone(h.history)), nil
		}
	}
	return nil, identity.UnavailableError{}
}

func (s StoreSet) phoneResetSuppressionMigrationCatalog(ctx context.Context, catalog []migrationHistory) ([]migrationHistory, error) {
	f := s.state.features
	if f == nil || f.phonePasswordReset == nil || !f.phonePasswordReset.suppression {
		return catalog, nil
	}
	invalid := identity.InvalidInputError{Field: "reference_phone_password_reset_suppression_migrations"}
	if ctx == nil {
		return nil, invalid
	}
	var base []migrations.Migration
	var cutoff bool
	for _, h := range catalog {
		switch h.namespace {
		case phoneResetSuppressionHistory, riskEvidenceSuppressionHistory:
			return nil, invalid
		case phoneResetPreparationHistory:
			base = append(base, h.history...)
		case UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace:
			for _, step := range h.history {
				if step.Version() == phoneResetCutoffVersion {
					base, cutoff = append(base, step), true
				}
			}
		}
	}
	if !cutoff || len(base) != 3 {
		return nil, invalid
	}
	slices.SortFunc(base, func(a, b migrations.Migration) int { return cmp.Compare(a.Version(), b.Version()) })
	full, err := (kernel.PhonePasswordResetRequestSuppressionMigrationSource{Base: fixedMigrationSource(base), Version: phoneResetSuppressionVersion, ValidationVersion: phoneResetSuppressionVersion + 1, IndexVersion: phoneResetSuppressionVersion + 2}).Load(ctx)
	if err != nil {
		return nil, err
	}
	schema := s.state.config.Schema
	risk := riskpg.ReservationMigrationSource{Base: riskpg.IssuanceIDMigrationSource{Base: riskpg.MigrationSource{Schema: schema, Version: 1000}, Version: 1001}, Version: 1002}
	issued, err := (riskpg.IssuedEvidenceSuppressionMigrationSource{Base: risk, Schema: schema, Version: riskEvidenceSuppressionVersion, ValidationVersion: riskEvidenceSuppressionVersion + 1}).Load(ctx)
	if err != nil {
		return nil, err
	}
	return append(catalog,
		migrationHistory{
			namespace: phoneResetSuppressionHistory,
			history:   full[len(full)-3:],
			owners: map[migrations.Version]ModuleID{
				phoneResetSuppressionVersion: "identity/postgres", phoneResetSuppressionVersion + 1: "identity/postgres", phoneResetSuppressionVersion + 2: "identity/postgres",
			},
			nativeOnly: true, nativeAfterReference: true,
			guards: []migrationGuard{{version: phoneResetSuppressionVersion, schema: "identity",
				columns:     []string{phoneResetSuppressionMarkerTable + ".phone_reset_request_preparation_suppressed"},
				constraints: []string{phoneResetSuppressionMarkerTable + ".identity_phone_reset_request_preparation_suppressed_shape"},
				functions:   []string{"guard_phone_reset_request_preparation_suppressed"}}},
		},
		migrationHistory{
			namespace: riskEvidenceSuppressionHistory,
			history:   issued[len(issued)-2:],
			owners:    map[migrations.Version]ModuleID{riskEvidenceSuppressionVersion: "identity/risk/postgres", riskEvidenceSuppressionVersion + 1: "identity/risk/postgres"},
			guards: []migrationGuard{{version: riskEvidenceSuppressionVersion, schema: schema,
				constraints: []string{"issued_evidence.risk_issued_user_identity", "issued_evidence.risk_issued_suppressed_initiation"}}},
		}), nil
}
