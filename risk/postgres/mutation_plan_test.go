package postgres

import (
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// assertExactPlan requires validate to accept base's plan and to refuse each
// single departure from the closed single-audit, single-lifecycle plan a
// record command declares, with no other feature hooks.
func assertExactPlan(t *testing.T, base func() kernel.CommandPlan, validate func(kernel.CommandPlan) error) {
	t.Helper()
	if err := validate(base()); err != nil {
		t.Fatal("the exact plan was refused", err)
	}
	other := kernel.HIBPCacheResetRegistration()
	if *base().Feature == other {
		other = kernel.RiskPolicyChangeRegistration()
	}
	for name, change := range map[string]func(*kernel.CommandPlan){
		"no feature":                   func(p *kernel.CommandPlan) { p.Feature = nil },
		"another feature":              func(p *kernel.CommandPlan) { p.Feature = &other },
		"another subject type":         func(p *kernel.CommandPlan) { p.SubjectType = "other" },
		"no lifecycle":                 func(p *kernel.CommandPlan) { p.Lifecycle = nil },
		"another event type":           func(p *kernel.CommandPlan) { l := *p.Lifecycle; l.EventType = "other"; p.Lifecycle = &l },
		"another event index":          func(p *kernel.CommandPlan) { l := *p.Lifecycle; l.EventIndex = 1; p.Lifecycle = &l },
		"another before version":       func(p *kernel.CommandPlan) { l := *p.Lifecycle; l.BeforeVersion++; p.Lifecycle = &l },
		"another after version":        func(p *kernel.CommandPlan) { l := *p.Lifecycle; l.AfterVersion++; p.Lifecycle = &l },
		"another canonical event":      func(p *kernel.CommandPlan) { l := *p.Lifecycle; l.CanonicalEventID = ""; p.Lifecycle = &l },
		"no audit":                     func(p *kernel.CommandPlan) { p.Audits = nil },
		"two audits":                   func(p *kernel.CommandPlan) { p.Audits = append(p.Audits, p.Audits[0]) },
		"a capability":                 func(p *kernel.CommandPlan) { p.Capability = &kernel.CapabilityPlan{} },
		"risk evidence":                func(p *kernel.CommandPlan) { p.RiskEvidence = &kernel.RiskEvidencePlan{} },
		"command counters":             func(p *kernel.CommandPlan) { p.CommandCounters = &kernel.CommandCounterPlan{} },
		"captcha evidence":             func(p *kernel.CommandPlan) { p.CaptchaEvidence = &kernel.CaptchaEvidencePlan{} },
		"a captcha replay reservation": func(p *kernel.CommandPlan) { p.CaptchaReplayReservation = true },
		"another audit event":          func(p *kernel.CommandPlan) { p.Audits[0].EventType = "other" },
		"another audit schema":         func(p *kernel.CommandPlan) { p.Audits[0].SchemaVersion = 2 },
		"an optional audit":            func(p *kernel.CommandPlan) { p.Audits[0].Required = false },
		"two required records":         func(p *kernel.CommandPlan) { p.Audits[0].RequiredRecordCount = 2 },
		"another retention class":      func(p *kernel.CommandPlan) { p.Audits[0].RetentionClass = "standard" },
		"no retention version":         func(p *kernel.CommandPlan) { p.Audits[0].RetentionPolicyVersion = 0 },
	} {
		p := base()
		p.Audits = append([]kernel.AuditPlan(nil), p.Audits...)
		change(&p)
		if validate(p) == nil {
			t.Fatal("a departing plan was accepted", name)
		}
	}
}

// The risk policy change command validates only against its exact plan.
func TestRiskPolicyChangePlanIsExact(t *testing.T) {
	config := policyChangeConfig(t)
	a, err := NewRiskPolicyChangeAuthority(config)
	if err != nil {
		t.Fatal(err)
	}
	command, err := a.PrepareChange(policyChangeBinding(config), 1, 7)
	if err != nil {
		t.Fatal(err)
	}
	spec, event, _, _, err := a.decode(command)
	if err != nil {
		t.Fatal(err)
	}
	assertExactPlan(t, func() kernel.CommandPlan {
		reg := kernel.RiskPolicyChangeRegistration()
		return kernel.CommandPlan{Feature: &reg, SubjectType: "risk_policy", Lifecycle: &kernel.LifecyclePlan{EventType: string(identity.LifecycleRiskPolicyChangedV1), BeforeVersion: 1, AfterVersion: 2, CanonicalEventID: event}, Audits: []kernel.AuditPlan{{EventType: spec.Operation.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected", RetentionPolicyVersion: 1}}}
	}, func(p kernel.CommandPlan) error { return a.ValidateFeatureCommand(command, p) })
}

// The HIBP cache reset command validates only against its exact plan.
func TestHIBPCacheResetPlanIsExact(t *testing.T) {
	a, err := NewHIBPCacheResetAuthority(hibpCacheAuthorityConfig())
	if err != nil {
		t.Fatal(err)
	}
	b := hibpCacheBinding()
	command, err := a.PrepareReset(b, 7, 9, hibpTestDirectory(b.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	_, event, _, _, err := a.decode(command)
	if err != nil {
		t.Fatal(err)
	}
	assertExactPlan(t, func() kernel.CommandPlan {
		reg := kernel.HIBPCacheResetRegistration()
		return kernel.CommandPlan{Feature: &reg, SubjectType: "hibp_configuration", Lifecycle: &kernel.LifecyclePlan{EventType: string(identity.LifecycleHIBPCacheResetV1), BeforeVersion: 7, AfterVersion: 8, CanonicalEventID: event}, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected", RetentionPolicyVersion: 1}}}
	}, func(p kernel.CommandPlan) error { return a.ValidateFeatureCommand(command, p) })
}

// The captcha site configuration change validates only against its exact
// plan, including whether it is the successor change.
func TestCaptchaConfigurationChangePlanIsExact(t *testing.T) {
	change, _, _, _ := configurationFixture(t)
	op := identity.CaptchaSiteConfigurationChangeOperation()
	b := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: change.site.config.TenantID, ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: string(change.site.config.SiteID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: change.site.config.PolicyID, PolicyVersion: change.site.config.PolicyVersion}
	command, err := change.PrepareChange(b, 7)
	if err != nil {
		t.Fatal(err)
	}
	_, event, _, err := change.decode(command)
	if err != nil {
		t.Fatal(err)
	}
	before := change.configurationRevision()
	base := func() kernel.CommandPlan {
		reg := kernel.CaptchaSiteConfigurationChangeRegistration()
		return kernel.CommandPlan{Feature: &reg, SubjectType: "captcha_site", Lifecycle: &kernel.LifecyclePlan{EventType: string(identity.LifecycleCaptchaConfigurationChangedV1), BeforeVersion: before, AfterVersion: before + 1, CanonicalEventID: event}, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected", RetentionPolicyVersion: 1}}}
	}
	validate := func(p kernel.CommandPlan) error { return change.ValidateFeatureCommand(command, p) }
	assertExactPlan(t, base, validate)
	successor := base()
	successor.CaptchaConfigurationSuccessor = !change.successor
	if validate(successor) == nil {
		t.Fatal("a plan for the other successor mode was accepted")
	}
}
