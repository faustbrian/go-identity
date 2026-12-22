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

// The kernel directory owns tenant disable/restore; these UPDATEs stand in for
// its committed transition (enabled flag and strictly advanced version), as in
// the other directory-authority consumers' integration tests.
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
	setTenant := func(ctx context.Context, enabled bool) error {
		_, err := pool.Raw().Exec(ctx, `UPDATE identity.tenant_authorities SET enabled=$2,version=version+1 WHERE tenant_id=$1`, string(tenant), enabled)
		return err
	}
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

	// A tenant missing from the directory denies, never defaults to enabled.
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.tenant_authorities WHERE tenant_id=$1`, string(tenant)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Configuration.CurrentConfiguration(ctx); !forbidden(err) {
		t.Fatal("missing directory tenant admitted", err)
	}
}
