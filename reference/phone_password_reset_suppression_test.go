package reference

import (
	"database/sql"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
)

func TestPhoneResetSuppressionRequiresAnonymizationHistory(t *testing.T) {
	n := &UserAnonymizationConfiguration{}
	c := StoreConfiguration{UserAnonymization: n, PhonePasswordReset: &PhonePasswordResetConfiguration{}}
	if err := validatePhoneResetSuppressionSelection(c); err != nil {
		t.Fatal("suppression off was refused", err)
	}
	c.PhonePasswordReset.Request.Suppression = true
	c.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance = true
	err := validatePhoneResetSuppressionSelection(c)
	var invalid identity.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Field != "reference_phone_password_reset_suppression_requires_anonymization_history" {
		t.Fatal("suppression without anonymization history was accepted", err)
	}
	n.EnablePhonePasswordResetRequestHistoricalInputRetirement = true
	if err := validatePhoneResetHistoricalInputSelection(c); err != nil {
		t.Fatal(err)
	}
	if err := validatePhoneResetSuppressionSelection(c); err != nil {
		t.Fatal("suppression with the anonymization histories was refused", err)
	}
	c.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance = false
	if err := validatePhoneResetSuppressionSelection(c); err == nil {
		t.Fatal("suppression without preparation provenance was accepted")
	}
}

func TestPhoneResetReportSendLimitedRequiresSuppression(t *testing.T) {
	c := StoreConfiguration{PhonePasswordReset: &PhonePasswordResetConfiguration{}, HTTPPhonePasswordReset: &HTTPPhonePasswordResetConfiguration{}}
	if err := validatePhoneResetReportSendLimited(c); err != nil {
		t.Fatal("default HTTP selection was refused", err)
	}
	c.HTTPPhonePasswordReset.ReportSendLimited = true
	var invalid identity.InvalidInputError
	if err := validatePhoneResetReportSendLimited(c); !errors.As(err, &invalid) || invalid.Field != "reference_http_phone_password_reset_report_send_limited_requires_suppression" {
		t.Fatal("ReportSendLimited without Suppression was accepted; it would reveal registered numbers", err)
	}
	c.PhonePasswordReset.Request.Suppression = true
	if err := validatePhoneResetReportSendLimited(c); err != nil {
		t.Fatal("ReportSendLimited with Suppression was refused", err)
	}
}

func TestPhoneResetSuppressionLedgerNamesAcceptedByNativeRunner(t *testing.T) {
	backend, err := migrationdb.New(new(sql.DB))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{phoneResetSuppressionHistory, riskEvidenceSuppressionHistory} {
		if _, err := backend.ForNamespace(name); err != nil {
			t.Errorf("native runner rejected migration namespace %q: %v", name, err)
		}
	}
}

func TestPhoneResetSuppressionMigrationCatalog(t *testing.T) {
	ctx := t.Context()
	provenance, err := appendPhoneResetRequestProvenanceHistory(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	cutoff, err := (kernel.PhonePasswordResetRequestPreparationProvenanceCutoffMigrationSource{Base: fixedMigrationSource(provenance[0].history), Version: phoneResetCutoffVersion}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	base := append(provenance, migrationHistory{namespace: UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace, history: cutoff[len(cutoff)-1:]})
	store := func(suppression bool) StoreSet {
		return StoreSet{state: &storeState{features: &featureState{phonePasswordReset: &phonePasswordResetState{suppression: suppression}}, config: VelocityStoreConfiguration{Schema: "identity_risk"}}}
	}
	if got, err := store(false).phoneResetSuppressionMigrationCatalog(ctx, base); err != nil || len(got) != len(base) {
		t.Fatal("suppression off added history", err)
	}
	got, err := store(true).phoneResetSuppressionMigrationCatalog(ctx, base)
	if err != nil || len(got) != len(base)+2 {
		t.Fatal("suppression history", err)
	}
	kernelHistory, riskHistory := got[len(got)-2], got[len(got)-1]
	if kernelHistory.namespace != phoneResetSuppressionHistory || len(kernelHistory.history) != 3 || !kernelHistory.nativeOnly || kernelHistory.history[2].TransactionMode() != migrations.TransactionModeNone || len(kernelHistory.guards) != 1 || kernelHistory.guards[0].version != phoneResetSuppressionVersion {
		t.Fatal("kernel suppression ledger", kernelHistory.namespace)
	}
	if riskHistory.namespace != riskEvidenceSuppressionHistory || len(riskHistory.history) != 2 || riskHistory.nativeOnly || len(riskHistory.guards) != 1 || len(riskHistory.guards[0].constraints) != 2 || riskHistory.guards[0].schema != "identity_risk" {
		t.Fatal("risk suppression ledger", riskHistory.namespace)
	}
	// Without the cutoff (no anonymization retirement history) it refuses.
	if _, err := store(true).phoneResetSuppressionMigrationCatalog(ctx, provenance); err == nil {
		t.Fatal("suppression history built without the provenance cutoff")
	}
	// It never adds its ledgers twice.
	if _, err := store(true).phoneResetSuppressionMigrationCatalog(ctx, got); err == nil {
		t.Fatal("suppression history appended twice")
	}
}
