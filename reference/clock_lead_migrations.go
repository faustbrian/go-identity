package reference

import (
	"context"
	"slices"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

// clockLeadVersionBase allocates the risk clock-lead swaps above every shared
// risk/postgres version (1000..1011) and every version a feature history
// allocates to identity/risk/postgres. ReferenceSchemaGenerate selects an
// owner's steps by version, so a lower allocation would export a swap before
// the table it alters.
const clockLeadVersionBase migrations.Version = 2001

// RiskClockLeadMigrationNamespace is the independent native ledger for the
// risk clock-lead swaps. The shared Reference prefix and its permanent
// allocations are unchanged.
const RiskClockLeadMigrationNamespace = "identity_risk_clock_lead"

// RiskClockLeadMigrationSource returns the identity/risk/postgres clock-lead
// swaps of the shared risk schema: three staged CHECK replacements each for
// counter_charges, velocity_attempts and issued_evidence, versions 2001..2009.
// Install it after MigrationSource with the native runner and
// RiskClockLeadMigrationNamespace; each stage retains its own transaction.
// ReferenceMigrationPlan and Apply include it, and Check reports
// identity/risk/postgres as MigrationRequired until it is installed. Source
// loading performs no IO.
func (s StoreSet) RiskClockLeadMigrationSource() migrations.Source {
	return riskClockLeadSource{stores: s}
}

type riskClockLeadSource struct{ stores StoreSet }

func (s riskClockLeadSource) Load(ctx context.Context) ([]migrations.Migration, error) {
	if s.stores.state == nil {
		return nil, identity.InvalidInputError{Field: "reference_stores"}
	}
	h, err := s.stores.riskClockLeadMigrationHistory(ctx)
	if err != nil {
		return nil, err
	}
	return h.history, nil
}

// riskClockLeadMigrationHistory follows the shared history, which installs
// issued_evidence (1000), counter_charges (1003) and velocity_attempts
// (1004) in the risk schema. Its staged swaps let an application-clock
// preparation or expiry lead database time by identity.MaximumStampLead.
// Each stage commits separately.
func (s StoreSet) riskClockLeadMigrationHistory(ctx context.Context) (migrationHistory, error) {
	schema := s.state.config.Schema
	return clockLeadHistory(ctx, RiskClockLeadMigrationNamespace, schema, []clockLeadStage{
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
		h.guards = append(h.guards, migrationGuard{version: steps[0].Version(), schema: schema, constraints: []string{stage.constraint}, readinessOnly: true})
		h.history = append(h.history, steps...)
	}
	return h, nil
}

// proxyPreviewClockLeadMigrationHistory follows identity_social_oauth, after
// its preview binding, preview retirement and maintenance stages, and swaps
// whichever preview shape check they installed. It is its own namespace so
// that a later maintenance phase still appends to identity_social_oauth's own
// ledger instead of landing below an applied clock-lead version. Preview
// retirement drops the base check by name and fails after this history, and
// an operator may install it outside the catalog, so the catalog selects this
// history only when it also selects preview retirement (directly or through
// maintenance). A preview deployment without retirement keeps the exact
// preview shape check. It is allocated above every
// identity/oauth/postgres version the preview history uses, so schema export
// orders it after the table.
func proxyPreviewClockLeadMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	steps, err := (oauthpg.ProxyPreviewClockLeadMigrationSource{Schema: schema, Version: clockLeadVersionBase}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	h := migrationHistory{namespace: proxyPreviewClockLeadHistory, history: steps, owners: make(map[migrations.Version]ModuleID, len(steps)),
		guards: []migrationGuard{{version: clockLeadVersionBase, schema: schema, constraints: []string{proxyPreviewClockLeadShapeName}, readinessOnly: true}}}
	for _, step := range steps {
		h.owners[step.Version()] = "identity/oauth/postgres"
	}
	return h, nil
}

const (
	proxyPreviewClockLeadHistory    = "identity_social_oauth_preview_clock_lead"
	proxyPreviewRetirementShapeName = "proxy_preview_bindings.proxy_preview_bindings_retirement_shape"
	proxyPreviewClockLeadShapeName  = "proxy_preview_bindings.proxy_preview_bindings_clock_lead_shape"
)

// proxyPreviewClockLeadReadinessGuards requires the preview clock-lead shape
// check in place of the preview retirement shape check that its cutover
// replaced, in every earlier history of that schema. The clock lead's own
// guards are unchanged.
func proxyPreviewClockLeadReadinessGuards(catalog []migrationHistory, history migrationHistory, guards []migrationGuard) []migrationGuard {
	if history.namespace == proxyPreviewClockLeadHistory {
		return guards
	}
	index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == proxyPreviewClockLeadHistory })
	if index < 0 || len(catalog[index].guards) == 0 {
		return guards
	}
	schema := catalog[index].guards[0].schema
	guards = slices.Clone(guards)
	for i := range guards {
		if guards[i].schema != schema {
			continue
		}
		guards[i].constraints = slices.Clone(guards[i].constraints)
		for j, constraint := range guards[i].constraints {
			if constraint == proxyPreviewRetirementShapeName {
				guards[i].constraints[j] = proxyPreviewClockLeadShapeName
			}
		}
	}
	return guards
}
