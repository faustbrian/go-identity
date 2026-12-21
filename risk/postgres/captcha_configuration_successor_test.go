package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func configurationSuccessorFixture(t *testing.T) (*CaptchaSiteConfigurationChange, *CaptchaSiteConfigurationChange, risk.EvidenceKey) {
	t.Helper()
	initial, key, _, second := configurationFixture(t)
	third := second
	third.Hostnames = []string{"third.example.com"}
	current, err := risk.NewCaptchaEvidenceCustody(second)
	if err != nil {
		t.Fatal(err)
	}
	next, err := risk.NewCaptchaEvidenceCustody(third)
	if err != nil {
		t.Fatal(err)
	}
	successor, err := NewCaptchaSiteConfigurationSuccessor(CaptchaSiteConfigurationChangeConfig{Authority: initial.site, Current: current, Next: next, EvidenceKeys: []risk.EvidenceKey{key}})
	if err != nil {
		t.Fatal("normal synthetic hostname successor was rejected", err)
	}
	return initial, successor, key
}

func TestCaptchaConfigurationSuccessorMigrationAllocation(t *testing.T) {
	source := CaptchaSiteConfigurationSuccessorMigrationSource{Schema: "risk_store", Version: 80, ValidationVersion: 81}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 || history[0].Version() != 80 || history[1].Version() != 81 {
		t.Fatal("successor installation and validation must have distinct forward allocations", err)
	}
	for _, migration := range history {
		if migration.DownSQL() != "" || migration.TransactionMode() != migrations.TransactionModeDefault {
			t.Fatal("retained configuration history has no destructive reversal")
		}
	}
	for _, invalid := range []CaptchaSiteConfigurationSuccessorMigrationSource{{}, {Schema: "public", Version: 80, ValidationVersion: 81}, {Schema: "risk_store", Version: 80, ValidationVersion: 80}, {Schema: "risk_store", Version: 81, ValidationVersion: 80}, {Schema: "risk_store", Version: 80, ValidationVersion: ^migrations.Version(0)}} {
		if history, err := invalid.Load(t.Context()); err == nil || history != nil {
			t.Fatal("invalid successor schema/version allocation admitted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("successor schema ignored canceled deployment", err)
	}
}

func TestCaptchaConfigurationSuccessorOwnsOnlySelectedRevision(t *testing.T) {
	initial, successor, _ := configurationSuccessorFixture(t)
	op := identity.CaptchaSiteConfigurationChangeOperation()
	binding := identity.CommandBinding{CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", CorrelationID: "AQEBAQEBAQEBAQEBAQEBAQ", TenantID: initial.site.config.TenantID, ActorID: "AwMDAwMDAwMDAwMDAwMDAw", ActorKind: authorization.SubjectServiceAccount, RecordID: string(initial.site.config.SiteID), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: initial.site.config.PolicyID, PolicyVersion: 3}
	command, err := successor.PrepareChange(binding, 1)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := command.Feature()
	var event identity.LifecycleEventID
	for _, field := range spec.Fields {
		if field.Name == "site.revision" && (field.Value.Kind != identity.FeatureUint64 || field.Value.Uint64 != 2) {
			t.Fatal("successor did not retain original revision two")
		}
		if field.Name == "site.event-id" {
			event = identity.LifecycleEventID(field.Value.Text)
		}
	}
	registration := kernel.CaptchaSiteConfigurationChangeRegistration()
	plan := kernel.CommandPlan{CaptchaConfigurationSuccessor: true, Feature: &registration, SubjectType: "captcha_site", Lifecycle: &kernel.LifecyclePlan{EventType: string(identity.LifecycleCaptchaConfigurationChangedV1), BeforeVersion: 2, AfterVersion: 3, CanonicalEventID: event}, Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, RetentionClass: "protected", RetentionPolicyVersion: 1}}}
	if err := successor.ValidateFeatureCommand(command, plan); err != nil {
		t.Fatal("selected native successor does not match public Kernel profile", err)
	}
	if err := initial.ValidateFeatureCommand(command, plan); err == nil {
		t.Fatal("legacy configuration owner acquired successor authority")
	}
	plan.CaptchaConfigurationSuccessor = false
	if err := successor.ValidateFeatureCommand(command, plan); err == nil {
		t.Fatal("native successor admitted without explicit Kernel selection")
	}
	if _, err := successor.ApplyFeature(context.Background(), kernel.Work{}, command); err == nil {
		t.Fatal("successor mutated outside the original Work")
	}
	if _, err := (CaptchaSiteVerifierProvisioningSource{Change: successor, Version: 61}).Load(t.Context()); err == nil {
		t.Fatal("successor was accepted as revision-one genesis")
	}
}
