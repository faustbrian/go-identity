//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
)

// hibpTestGlobalAuthorityID is the fixture deployment's directory authority.
const hibpTestGlobalAuthorityID = "hibp-deployment"

// installHIBPDirectoryAuthority applies only the kernel directory-authority
// step for the profile tenant; the fixture already installed the kernel base.
func installHIBPDirectoryAuthority(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID) {
	t.Helper()
	list, err := kernel.DirectoryAuthorityMigrationSource{Base: kernel.MigrationSource{}, Version: 69, GlobalAuthorityID: hibpTestGlobalAuthorityID, TenantIDs: []identity.TenantID{tenant}}.Load(ctx)
	if err != nil || len(list) == 0 || list[len(list)-1].Version() != 69 {
		t.Fatal("directory authority migration unavailable", err)
	}
	if _, err := pool.Raw().Exec(ctx, list[len(list)-1].UpSQL()); err != nil {
		t.Fatal("directory authority migration", err)
	}
}

func installHIBPConfiguration(t *testing.T, ctx context.Context, pool *database.Pool, c HIBPConfigurationChangeConfig, expected uint64) {
	t.Helper()
	installHIBPDirectoryAuthority(t, ctx, pool, c.Profile.TenantID)
	for _, source := range []migrations.Source{HIBPConfigurationMigrationSource{Schema: c.Profile.Schema, Version: 70}, HIBPConfigurationEnrollmentSource{Config: c, ExpectedRevision: expected, Version: 74}} {
		list, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, migration := range list {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("selected forward migration", migration.Name(), err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
}

type hibpConfigurationProductionOutboxFailure struct {
	kernel.CanonicalHIBPConfigurationLifecycleContributor
}

func (c hibpConfigurationProductionOutboxFailure) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	if err := c.CanonicalHIBPConfigurationLifecycleContributor.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
func (c hibpConfigurationProductionOutboxFailure) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return c.CanonicalHIBPConfigurationLifecycleContributor.(kernel.RecoveryContributor).RecoverParticipant(ctx, w)
}

func hibpConfigurationExecutor(t *testing.T, pool *database.Pool, reset HIBPCacheResetExecutorConfig, cfg HIBPConfigurationChangeConfig, fail bool) *HIBPConfigurationChangeExecutor {
	t.Helper()
	exec, err := NewHIBPConfigurationChangeExecutor(hibpConfigurationExecutorConfig(t, pool, reset, cfg, fail))
	if err != nil {
		t.Fatal(err)
	}
	return exec
}

func hibpConfigurationExecutorConfig(t *testing.T, pool *database.Pool, reset HIBPCacheResetExecutorConfig, cfg HIBPConfigurationChangeConfig, fail bool) HIBPConfigurationChangeExecutorConfig {
	t.Helper()
	a, err := NewHIBPConfigurationChangeAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	caller := reset.Caller.Clone()
	caller.Request.Action = authorization.Action(identity.HIBPConfigurationChangeOperation().OperationID)
	cc := reset.Coordinator
	cc.QueryPolicy = &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: cfg.Profile.PolicyVersion, Authorization: siteFixturePolicy{caller: caller}}
	cc.AdmissionPolicy = cc.QueryPolicy
	writer, ok := reset.Lifecycle.(kernel.CanonicalHIBPConfigurationLifecycleContributor)
	if !ok {
		t.Fatal("actual outbox lacks exact configuration arm")
	}
	var selected kernel.LifecycleContributor = writer
	if fail {
		selected = hibpConfigurationProductionOutboxFailure{writer}
	}
	return HIBPConfigurationChangeExecutorConfig{Pool: pool, Authority: a, Audit: reset.Audit, Lifecycle: selected, Coordinator: cc, Caller: caller, RetentionPolicyVersion: reset.RetentionPolicyVersion, GlobalAuthorityID: hibpTestGlobalAuthorityID}
}

func TestHIBPConfigurationNativeActualTransitionPreservesOriginalReset(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, reset, resetConfig := hibpNativeProductionFixture(t, ctx, false)
	pool, trace := hibpConfigurationTracePool(t, ctx, pool)
	cfg := hibpConfigurationConfig(t)
	originalID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	original, err := reset.Prepare(ctx, originalID, 1)
	if err != nil {
		t.Fatal(err)
	}
	installHIBPConfiguration(t, ctx, pool, cfg, 1)
	hibpConfigurationQueryVolume(t, ctx, pool, cfg)
	// This command was prepared by the reset-only API before the forward schema.
	// It must keep its exact original intent and execute through the original Work.
	if r, err := reset.Execute(ctx, original); err != nil || r.Outcome != identity.CommitOutcomeCommitted || r.Feature.AfterVersion != 2 {
		t.Fatal("old prepared reset lost compatibility", err)
	}
	key, _ := base64.RawURLEncoding.DecodeString(string(originalID))
	readOriginal := func() [4][]byte {
		var fields [4][]byte
		if err := pool.Raw().QueryRow(ctx, `SELECT claim.safe_fields,command.command_plan,command.result,claim.fingerprint FROM identity.commands AS command JOIN identity.identity_command_id_claims AS claim USING(command_id,tenant_id,purpose) WHERE command.command_id=$1`, key).Scan(&fields[0], &fields[1], &fields[2], &fields[3]); err != nil {
			t.Fatal(err)
		}
		return fields
	}
	before := readOriginal()
	exec := hibpConfigurationExecutor(t, pool, resetConfig, cfg, false)
	current, err := exec.CurrentConfiguration(ctx)
	if err != nil || !current.Valid() || current.Binding() != cfg.Current || current.Generation() != 1 || current.Version() != 2 {
		t.Fatal("actual enrolled current configuration unavailable", err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := exec.Prepare(ctx, id, 2)
	if err != nil {
		t.Fatal(err)
	}
	competingID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	competing, err := exec.Prepare(ctx, competingID, 2)
	if err != nil {
		t.Fatal(err)
	}
	result, err := exec.Execute(ctx, command)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature.BeforeVersion != 2 || result.Feature.AfterVersion != 3 {
		t.Fatal("actual provider configuration did not commit", err)
	}
	current, err = exec.CurrentConfiguration(ctx)
	if err != nil || current.Binding() != cfg.Next || current.Generation() != 2 || current.Version() != 3 {
		t.Fatal("actual next concrete configuration did not become current", err)
	}
	if r, err := exec.Execute(ctx, competing); err == nil || r.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("competing stale native change committed", err)
	}
	if again, err := exec.Execute(ctx, command); err != nil || again.Outcome != identity.CommitOutcomeCommitted || again.Feature.AfterVersion != 3 {
		t.Fatal("original configuration retry changed outcome", err)
	}
	if recovered, err := reset.Recover(ctx, originalID); err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Feature.AfterVersion != 2 {
		t.Fatal("provider change destroyed original reset recovery", err)
	}
	if selected, err := reset.CurrentReset(ctx, originalID); err == nil || selected.Valid() {
		t.Fatal("historical reset remained current clear authority")
	}
	after := readOriginal()
	for i := range before {
		if !bytes.Equal(before[i], after[i]) {
			t.Fatal("configuration change rewrote original reset command/plan/result/fingerprint")
		}
	}
	var events int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_outbox_bindings WHERE canonical_event_id IS NOT NULL`).Scan(&events); err != nil || events != 2 {
		t.Fatal("wrong retained canonical effect count", err, events)
	}
	hibpConfigurationQueryEvidence(t, ctx, pool, exec.authority, trace)
}

func TestHIBPConfigurationNativeOutboxFailureKeepsOldCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, _, resetConfig := hibpNativeProductionFixture(t, ctx, false)
	cfg := hibpConfigurationConfig(t)
	installHIBPConfiguration(t, ctx, pool, cfg, 1)
	exec := hibpConfigurationExecutor(t, pool, resetConfig, cfg, true)
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := exec.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := exec.Execute(ctx, command); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("actual failed outbox suffix committed configuration")
	}
	current, err := exec.CurrentConfiguration(ctx)
	if err != nil || current.Binding() != cfg.Current || current.Generation() != 1 || current.Version() != 1 {
		t.Fatal("rollback lost actual old Client custody", err)
	}
	var effects, events int
	if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM risk_store.hibp_cache_resets),(SELECT count(*) FROM public.identity_outbox_bindings WHERE canonical_event_id IS NOT NULL)`).Scan(&effects, &events); err != nil || effects != 0 || events != 0 {
		t.Fatal("failed configuration left partial effects", err, effects, events)
	}
}
