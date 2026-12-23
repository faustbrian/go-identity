//go:build integration

package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/risk"
)

// Tenant disable and restore run through the kernel's own native command
// (TenantLifecycleExecutor), not direct writes to identity.tenant_authorities.
func TestHIBPCurrentConfigurationTenantDisablementPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	pool, _, resetConfig := hibpNativeProductionFixture(t, ctx, false)
	c, transport := hibpCurrentPolicyConfig(t)
	hibpConfig := c.Configuration.authority.config
	installHIBPConfiguration(t, ctx, pool, hibpConfig, 1)
	for _, global := range []string{"", "has space", strings.Repeat("g", 129)} {
		invalid := hibpConfigurationExecutorConfig(t, pool, resetConfig, hibpConfig, false)
		invalid.GlobalAuthorityID = global
		if exec, err := NewHIBPConfigurationChangeExecutor(invalid); !errors.Is(err, risk.ErrInvalidPolicy) || exec != nil {
			t.Fatal("executor composed without a valid directory authority", err)
		}
	}
	c.Configuration = hibpConfigurationExecutor(t, pool, resetConfig, hibpConfig, false)
	var policyConfig RiskPolicyChangeExecutorConfig
	c.Policy, policyConfig = hibpCurrentPolicyExecutor(t, ctx, pool, resetConfig)
	sink, err := auditpg.New(pool.Raw(), auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	c.Observation.Delivery = audit.RecorderConfig{Sink: sink, Mode: audit.DeliveryFailClosed}
	provider, err := NewHIBPCurrentPolicyProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	tenant := policyConfig.Authority.config.TenantID
	if tenant != hibpConfig.Profile.TenantID {
		t.Fatal("fixture policy and HIBP profile tenants differ")
	}
	lifecycle := newHIBPTenantLifecycle(t, ctx, pool, resetConfig, tenant)
	setTenant := lifecycle.set
	forbidden := func(err error) bool { return errors.As(err, &identity.ForbiddenError{}) }

	// A GlobalAuthorityID with no directory row reads as Forbidden, the same
	// as a disabled tenant.
	foreignConfig := hibpConfigurationExecutorConfig(t, pool, resetConfig, hibpConfig, false)
	foreignConfig.GlobalAuthorityID = "other-deployment"
	foreign, err := NewHIBPConfigurationChangeExecutor(foreignConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := foreign.CurrentConfiguration(ctx); !forbidden(err) {
		t.Fatal("unknown global directory authority admitted", err)
	}

	// A tenant missing from the directory denies, never defaults to enabled.
	// Checked before any transition: retained transition history keeps a
	// tenant row from being deleted afterwards.
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.tenant_authorities WHERE tenant_id=$1`, string(tenant)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Configuration.CurrentConfiguration(ctx); !forbidden(err) {
		t.Fatal("missing directory tenant admitted", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.tenant_authorities(tenant_id,version,enabled) VALUES($1,1,true)`, string(tenant)); err != nil {
		t.Fatal(err)
	}

	current, err := c.Configuration.CurrentConfiguration(ctx)
	if err != nil || current.TenantAuthorityVersion() != 1 {
		t.Fatal("enabled tenant current configuration unavailable", err)
	}
	enabled := hibpCurrentRequest(t, tenant, 3, "synthetic-hibp-tenant-enabled")
	if signal, err := provider.Assess(ctx, enabled); err != nil || signal.State != risk.SignalClean || transport.calls.Load() != 1 {
		t.Fatal("enabled tenant denied", err)
	}

	if err := setTenant(ctx, false); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Configuration.CurrentConfiguration(ctx); !forbidden(err) {
		t.Fatal("disabled tenant kept current HIBP configuration", err)
	}
	disabled := hibpCurrentRequest(t, tenant, 3, "synthetic-hibp-tenant-disabled")
	if signal, err := provider.Assess(ctx, disabled); !forbidden(err) || signal.State != 0 {
		t.Fatal("disabled tenant obtained provider evidence", err)
	}
	if transport.calls.Load() != 1 {
		t.Fatal("disabled tenant reached the provider")
	}

	// Restore advances the version again; it admits under the new version and
	// never revives the earlier enabled snapshot.
	if err := setTenant(ctx, true); err != nil {
		t.Fatal(err)
	}
	restored, err := c.Configuration.CurrentConfiguration(ctx)
	if err != nil || restored.TenantAuthorityVersion() != 3 || restored == current {
		t.Fatal("restored tenant not admitted under its new version", err)
	}
	if signal, err := provider.Assess(ctx, disabled); err != nil || signal.State != risk.SignalClean || transport.calls.Load() != 2 {
		t.Fatal("restored tenant denied", err)
	}

	// Both crossings leave the tenant enabled, so only the directory versions
	// recorded in the observation can deny the result.
	for i, crossing := range []struct {
		name string
		hook func() error
	}{
		{"disable-restore", func() error {
			if err := setTenant(ctx, false); err != nil {
				return err
			}
			return setTenant(ctx, true)
		}},
		{"global-epoch", func() error {
			_, err := pool.Raw().Exec(ctx, `UPDATE identity.global_authorities SET version=version+1 WHERE authority_id=$1`, hibpTestGlobalAuthorityID)
			return err
		}},
	} {
		calls := transport.calls.Load()
		transport.setHook(crossing.hook)
		request := hibpCurrentRequest(t, tenant, 3, "synthetic-hibp-tenant-crossing-"+crossing.name)
		signal, err := provider.Assess(ctx, request)
		transport.setHook(nil)
		if !errors.Is(err, risk.ErrInvalidEvidenceExecution) || signal != (risk.Signal{}) || transport.calls.Load() != calls+1 {
			t.Fatal("directory version change during provider IO returned usable evidence", crossing.name, err)
		}
		after, err := c.Configuration.CurrentConfiguration(ctx)
		if err != nil || (i == 0 && after.TenantAuthorityVersion() != restored.TenantAuthorityVersion()+2) || (i == 1 && after.GlobalAuthorityVersion() != restored.GlobalAuthorityVersion()+1) {
			t.Fatal("crossing did not advance the expected directory version", crossing.name, err)
		}
	}

	// A disable committed during provider IO denies the result.
	transport.setHook(func() error { return setTenant(ctx, false) })
	crossing := hibpCurrentRequest(t, tenant, 3, "synthetic-hibp-tenant-crossing")
	if signal, err := provider.Assess(ctx, crossing); !forbidden(err) || signal.State != 0 {
		t.Fatal("tenant disable during provider IO returned usable evidence", err)
	}
	transport.setHook(nil)
	if transport.calls.Load() != 5 {
		t.Fatal("crossing request did not reach the provider exactly once")
	}
	if _, err := c.Configuration.CurrentConfiguration(ctx); !forbidden(err) {
		t.Fatal("tenant disabled during IO stayed current", err)
	}

}

// Cache reset and configuration change bind the directory authority observed at
// Prepare and require it again in Work. A disabled tenant is refused at Prepare;
// a disable, a disable and restore, or a global epoch change committed after
// Prepare is refused inside the original Work: Forbidden, recovered as not
// committed, and no profile change. A fresh Prepare after restore commits.
func TestHIBPMutationsRequireActiveDirectoryAuthorityPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	pool, reset, resetConfig := hibpNativeProductionFixture(t, ctx, false)
	cfg := hibpConfigurationConfig(t)
	installHIBPConfiguration(t, ctx, pool, cfg, 1)
	change := hibpConfigurationExecutor(t, pool, resetConfig, cfg, false)
	tenant := cfg.Profile.TenantID
	exec := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	lifecycle := newHIBPTenantLifecycle(t, ctx, pool, resetConfig, tenant)
	setTenant := func(enabled bool) {
		t.Helper()
		if err := lifecycle.set(ctx, enabled); err != nil {
			t.Fatal("native tenant transition", enabled, err)
		}
	}
	bumpGlobal := func() {
		t.Helper()
		exec(t, `UPDATE identity.global_authorities SET version=version+1 WHERE authority_id=$1`, hibpTestGlobalAuthorityID)
	}
	revision := func() string {
		t.Helper()
		var text string
		if err := pool.Raw().QueryRow(ctx, `SELECT revision::text FROM `+cfg.Profile.Schema+`.hibp_cache_profiles WHERE tenant_id=$1`, string(tenant)).Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}
	forbidden := func(err error) bool { return errors.As(err, &identity.ForbiddenError{}) }
	newID := func() identity.CommandID {
		t.Helper()
		id, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	type mutation struct {
		name    string
		prepare func(identity.CommandID, uint64) (identity.Command, error)
		execute func(identity.Command) (identity.CommandResult, error)
		recover func(identity.CommandID) (identity.CommandResult, error)
	}
	mutations := []mutation{
		{"cache-reset", func(id identity.CommandID, v uint64) (identity.Command, error) { return reset.Prepare(ctx, id, v) }, func(c identity.Command) (identity.CommandResult, error) { return reset.Execute(ctx, c) }, func(id identity.CommandID) (identity.CommandResult, error) { return reset.Recover(ctx, id) }},
		{"configuration-change", func(id identity.CommandID, v uint64) (identity.Command, error) { return change.Prepare(ctx, id, v) }, func(c identity.Command) (identity.CommandResult, error) { return change.Execute(ctx, c) }, func(id identity.CommandID) (identity.CommandResult, error) { return change.Recover(ctx, id) }},
	}
	// refused prepares under the current directory, applies the change, and
	// requires the original Work to refuse with no committed effect.
	refused := func(t *testing.T, m mutation, crossing func()) {
		t.Helper()
		id := newID()
		command, err := m.prepare(id, 1)
		if err != nil {
			t.Fatal(m.name, err)
		}
		crossing()
		result, err := m.execute(command)
		if !forbidden(err) || result.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("directory change after Prepare not refused as Forbidden and not committed", m.name, result.Outcome, err)
		}
		// Recover returns the original outcome and its Forbidden refusal.
		recovered, err := m.recover(id)
		if !forbidden(err) || recovered.Outcome != identity.CommitOutcomeNotCommitted {
			t.Fatal("refused mutation did not recover as Forbidden and not committed", m.name, recovered.Outcome, err)
		}
		if revision() != "1" {
			t.Fatal("refused mutation changed the HIBP profile", m.name)
		}
	}

	for _, global := range []string{"", "has space"} {
		invalid := resetConfig
		invalid.GlobalAuthorityID = global
		if e, err := NewHIBPCacheResetExecutor(invalid); !errors.Is(err, risk.ErrInvalidPolicy) || e != nil {
			t.Fatal("reset executor composed without a valid directory authority", err)
		}
	}

	setTenant(false)
	for _, m := range mutations {
		if _, err := m.prepare(newID(), 1); !forbidden(err) {
			t.Fatal("disabled tenant prepared a mutation", m.name, err)
		}
	}
	setTenant(true)

	for _, m := range mutations {
		t.Run(m.name+"/disabled-after-prepare", func(t *testing.T) {
			t.Cleanup(func() { setTenant(true) })
			refused(t, m, func() { setTenant(false) })
		})
		t.Run(m.name+"/restored-after-prepare", func(t *testing.T) {
			refused(t, m, func() { setTenant(false); setTenant(true) })
		})
		t.Run(m.name+"/global-epoch-after-prepare", func(t *testing.T) {
			refused(t, m, bumpGlobal)
		})
	}

	// A command prepared for this deployment cannot run through an executor
	// configured for another directory authority, before any native IO.
	foreignReset := resetConfig
	foreignReset.GlobalAuthorityID = "other-deployment"
	otherReset, err := NewHIBPCacheResetExecutor(foreignReset)
	if err != nil {
		t.Fatal(err)
	}
	foreignChange := hibpConfigurationExecutorConfig(t, pool, resetConfig, cfg, false)
	foreignChange.GlobalAuthorityID = "other-deployment"
	otherChange, err := NewHIBPConfigurationChangeExecutor(foreignChange)
	if err != nil {
		t.Fatal(err)
	}
	pendingReset, err := reset.Prepare(ctx, newID(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherReset.Execute(ctx, pendingReset); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("reset executed under a foreign directory authority", err)
	}
	pendingChange, err := change.Prepare(ctx, newID(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherChange.Execute(ctx, pendingChange); !errors.Is(err, risk.ErrInvalidEvidenceExecution) {
		t.Fatal("configuration change executed under a foreign directory authority", err)
	}
	if revision() != "1" {
		t.Fatal("foreign directory execution changed the HIBP profile")
	}

	// Fresh Prepares under the current directory commit both mutations.
	if result, err := reset.Execute(ctx, pendingReset); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("current directory cache reset refused", err)
	}
	freshChange, err := change.Prepare(ctx, newID(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := change.Execute(ctx, freshChange); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("current directory configuration change refused", err)
	}
	if revision() != "3" {
		t.Fatal("current directory mutations did not advance the profile", revision())
	}
}
