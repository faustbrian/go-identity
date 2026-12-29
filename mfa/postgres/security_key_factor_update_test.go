package mfapostgres

import (
	"context"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// The removal effect storage is one forward-only step after validated
// step-up target storage: a bounded CREATE TABLE that changes no existing
// table.
func TestSecurityKeyFactorUpdateMigrationSourceCreatesTheEffectTable(t *testing.T) {
	native := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	confirmed := SecurityKeyFactorMigrationSource{Base: SecurityKeyEnrollmentMigrationSource{Base: FactorReferenceMigrationSource{Base: native, Version: 5}, Version: 6}, IndexVersion: 7, Version: 8}
	proofs := SecurityKeyStepUpMigrationSource{Base: confirmed, Version: 9}
	targets := SecurityKeyStepUpTargetMigrationSource{Base: proofs, Version: 10, ValidationVersion: 11}
	before, err := targets.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	after, err := (SecurityKeyFactorUpdateMigrationSource{Base: targets, Version: 12}).Load(t.Context())
	if err != nil || len(after) != len(before)+1 {
		t.Fatal("removal effect storage unavailable", err)
	}
	for i, old := range before {
		if after[i] != old {
			t.Fatal("shipped history changed")
		}
	}
	step := after[len(before)]
	if step.Name() != "identity_mfa_security_key_factor_update_effects" || step.DownSQL() != "" || !strings.HasPrefix(step.UpSQL(), "SET LOCAL lock_timeout") ||
		strings.Count(step.UpSQL(), "CREATE TABLE") != 1 || strings.Contains(step.UpSQL(), "ALTER TABLE") || strings.Contains(step.UpSQL(), "DROP") {
		t.Fatal("removal effect storage is not one bounded forward-only CREATE TABLE")
	}
	for _, source := range []SecurityKeyFactorUpdateMigrationSource{{}, {Base: proofs, Version: 12}, {Base: targets, Version: 11}, {Base: targets}} {
		if history, err := source.Load(t.Context()); err == nil || history != nil {
			t.Fatal("a malformed removal effect source loaded")
		}
	}
}

// The removal runs under exactly the operation the WebAuthn self-removal
// participant admits, and is a protected credential mutation.
func TestSecurityKeyFactorUpdateOperationIsTheSelfRemovalParent(t *testing.T) {
	want := identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.factor-update", SchemaID: "mfa-security-key-remove", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if securityKeyFactorUpdateOperation() != want || securityKeyFactorUpdateOperation() == factorUpdateOperation() {
		t.Fatal("the removal operation is not the self-removal parent", securityKeyFactorUpdateOperation())
	}
}

type securityKeyRemovalUnitSessions struct{}

func (securityKeyRemovalUnitSessions) Apply(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error {
	return nil
}
func (securityKeyRemovalUnitSessions) Check(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error {
	return nil
}
func (securityKeyRemovalUnitSessions) Recover(context.Context, kernel.RecoveryWork, kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

type securityKeyRemovalUnitPrimary struct{}

func (securityKeyRemovalUnitPrimary) PrepareSecurityKeyFactorUpdate(context.Context, mfa.FactorUpdateRequest, identity.CommandID) (SecurityKeyStepUpPrimary, error) {
	return nil, identity.ForbiddenError{}
}

type securityKeyRemovalUnitRecovery struct{ id [32]byte }

func (r securityKeyRemovalUnitRecovery) FactorRemovalRecoveryIdentity() [32]byte { return r.id }
func (securityKeyRemovalUnitRecovery) CheckFactorRemovalRecovery(context.Context, kernel.Work, kernel.FeatureExecutionContributor, identity.Command) error {
	return nil
}

// Construction refuses a step-up service without factor-management proofs,
// missing session owners, ages outside (0, 5m] and every inconsistent
// recovery selection, before any IO.
func TestSecurityKeyFactorUpdateServiceRefusesComposition(t *testing.T) {
	selected := &SecurityKeyActiveStepUpService{state: &securityKeyStepUpState{config: SecurityKeyActiveStepUpConfig{FactorUpdate: true}}}
	unselected := &SecurityKeyActiveStepUpService{state: &securityKeyStepUpState{}}
	good := SecurityKeyFactorUpdateConfig{Primary: securityKeyRemovalUnitPrimary{}, Sessions: securityKeyRemovalUnitSessions{}, MaximumAge: time.Minute, PrimaryMaximumAge: time.Minute}
	for name, c := range map[string]struct {
		stepup *SecurityKeyActiveStepUpService
		edit   func(*SecurityKeyFactorUpdateConfig)
	}{
		"nil step-up":        {nil, func(*SecurityKeyFactorUpdateConfig) {}},
		"unselected step-up": {unselected, func(*SecurityKeyFactorUpdateConfig) {}},
		"no primary":         {selected, func(c *SecurityKeyFactorUpdateConfig) { c.Primary = nil }},
		"no sessions":        {selected, func(c *SecurityKeyFactorUpdateConfig) { c.Sessions = nil }},
		"zero factor age":    {selected, func(c *SecurityKeyFactorUpdateConfig) { c.MaximumAge = 0 }},
		"long factor age":    {selected, func(c *SecurityKeyFactorUpdateConfig) { c.MaximumAge = 6 * time.Minute }},
		"zero primary age":   {selected, func(c *SecurityKeyFactorUpdateConfig) { c.PrimaryMaximumAge = 0 }},
		"long primary age":   {selected, func(c *SecurityKeyFactorUpdateConfig) { c.PrimaryMaximumAge = 6 * time.Minute }},
		"owner without path": {selected, func(c *SecurityKeyFactorUpdateConfig) {
			c.RemovalRecovery = securityKeyRemovalUnitRecovery{id: [32]byte{1}}
		}},
		"path without owner": {selected, func(c *SecurityKeyFactorUpdateConfig) { c.RemovalRecoveryPath = auth.RecoveryPathEmail }},
		"zero owner identity": {selected, func(c *SecurityKeyFactorUpdateConfig) {
			c.RemovalRecoveryPath, c.RemovalRecovery = auth.RecoveryPathEmail, securityKeyRemovalUnitRecovery{}
		}},
		"unsupported recovery": {selected, func(c *SecurityKeyFactorUpdateConfig) { c.RemovalRecoveryPath = auth.RecoveryPath(99) }},
	} {
		config := good
		c.edit(&config)
		if service, err := NewSecurityKeyFactorUpdateService(c.stepup, config); err == nil || service != nil {
			t.Fatal("a malformed removal composition was accepted:", name)
		}
	}
}
