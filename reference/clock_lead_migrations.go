package reference

import (
	"context"

	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// clockLeadVersionBase allocates the risk clock-lead swaps above every shared
// risk/postgres version (1000..1011) and every version a feature history
// allocates to identity/risk/postgres. ReferenceSchemaGenerate selects an
// owner's steps by version, so a lower allocation would export a swap before
// the table it alters.
const clockLeadVersionBase migrations.Version = 2001

// riskClockLeadMigrationHistory follows the shared history, which installs
// issued_evidence (1000), counter_charges (1003) and velocity_attempts
// (1004) in the risk schema. Its staged swaps let an application-clock
// preparation or expiry lead database time by identity.MaximumStampLead.
// Each stage commits separately.
func (s StoreSet) riskClockLeadMigrationHistory(ctx context.Context) (migrationHistory, error) {
	schema := s.state.config.Schema
	return clockLeadHistory(ctx, "identity_risk_clock_lead", schema, []clockLeadStage{
		{riskpg.CounterChargeClockLeadMigrationSource{Schema: schema, Version: clockLeadVersionBase}, "counter_charges.counter_charges_prepared_at_lead_check"},
		{riskpg.VelocityAttemptClockLeadMigrationSource{Schema: schema, Version: clockLeadVersionBase + 3}, "velocity_attempts.velocity_attempts_recorded_at_lead_check"},
		{riskpg.IssuedEvidenceClockLeadMigrationSource{Schema: schema, Version: clockLeadVersionBase + 6}, "issued_evidence.issued_evidence_lifetime_lead_check"},
	})
}

// captchaClockLeadMigrationHistory follows identity_signup_captcha, which
// installs the risk base (issued_evidence) and CaptchaMigrationSource
// (captcha_issued_evidence) in the CAPTCHA schema.
func captchaClockLeadMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	return clockLeadHistory(ctx, "identity_signup_captcha_clock_lead", schema, []clockLeadStage{
		{riskpg.IssuedEvidenceClockLeadMigrationSource{Schema: schema, Version: clockLeadVersionBase}, "issued_evidence.issued_evidence_lifetime_lead_check"},
		{riskpg.CaptchaIssuedEvidenceClockLeadMigrationSource{Schema: schema, Version: clockLeadVersionBase + 3}, "captcha_issued_evidence.captcha_issued_evidence_lifetime_lead_check"},
	})
}

type clockLeadStage struct {
	source     migrations.Source
	constraint string
}

// clockLeadHistory concatenates three-stage swaps owned by
// identity/risk/postgres. Readiness requires each replacement CHECK from its
// expansion stage on.
func clockLeadHistory(ctx context.Context, namespace, schema string, stages []clockLeadStage) (migrationHistory, error) {
	h := migrationHistory{namespace: namespace, owners: make(map[migrations.Version]ModuleID)}
	for _, stage := range stages {
		steps, err := stage.source.Load(ctx)
		if err != nil {
			return migrationHistory{}, err
		}
		for _, step := range steps {
			h.owners[step.Version()] = "identity/risk/postgres"
		}
		h.guards = append(h.guards, migrationGuard{version: steps[0].Version(), schema: schema, constraints: []string{stage.constraint}})
		h.history = append(h.history, steps...)
	}
	return h, nil
}
