//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	clock "github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

type hibpResetProductionOutboxFailure struct {
	kernel.CanonicalHIBPCacheResetLifecycleContributor
}

func (o hibpResetProductionOutboxFailure) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	if err := o.CanonicalHIBPCacheResetLifecycleContributor.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
func (o hibpResetProductionOutboxFailure) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return o.CanonicalHIBPCacheResetLifecycleContributor.(kernel.RecoveryContributor).RecoverParticipant(ctx, w)
}

func hibpNativeProductionFixture(t *testing.T, ctx context.Context, failOutbox bool) (*database.Pool, *HIBPCacheResetExecutor, HIBPCacheResetExecutorConfig) {
	t.Helper()
	pool, _ := siteFixture(t, ctx, true)
	cfg := hibpCacheAuthorityConfig()
	a, err := NewHIBPCacheResetAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []interface {
		Load(context.Context) ([]migrations.Migration, error)
	}{HIBPCacheResetMigrationSource{Schema: cfg.Schema, Version: 60}, HIBPCacheResetProvisioningSource{Config: cfg, Version: 61}} {
		list, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range list {
			if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
				t.Fatal("native HIBP migration", m.Name(), err)
			}
		}
	}
	installHIBPDirectoryAuthority(t, ctx, pool, cfg.TenantID)
	caller := authorization.DecisionContext{PolicyRevision: authorization.Revision(cfg.PolicyVersion), Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "BQUFBQUFBQUFBQUFBQUFBQ"}, Tenant: authorization.TenantID(cfg.TenantID), Action: authorization.Action(identity.HIBPCacheResetOperation().OperationID), Resource: authorization.Resource{Type: kernel.HIBPConfigurationResource, ID: authorization.ResourceID(cfg.ProfileID)}}}
	scope := authority.AuthorityScope{TenantID: caller.Request.Tenant, PolicyNamespace: cfg.AuthorityNamespace, SubjectID: caller.Request.Subject.ID}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.InitializeAuthority(ctx, tx, scope, time.Second); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	query := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: cfg.PolicyVersion, Authorization: siteFixturePolicy{caller: caller}}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := identityoutbox.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	var selected kernel.LifecycleContributor = outbox
	if failOutbox {
		selected = hibpResetProductionOutboxFailure{outbox}
	}
	c := HIBPCacheResetExecutorConfig{Pool: pool, Authority: a, Audit: audits, Lifecycle: selected, Caller: caller, RetentionPolicyVersion: 1, GlobalAuthorityID: hibpTestGlobalAuthorityID,
		Coordinator: kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: query, AdmissionPolicy: query}}
	exec, err := NewHIBPCacheResetExecutor(c)
	if err != nil {
		t.Fatal(err)
	}
	return pool, exec, c
}

func TestHIBPCacheResetNativeProduction(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, exec, cfg := hibpNativeProductionFixture(t, ctx, false)
	id, _ := identity.NewCommandID()
	command, err := exec.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal("original reset preparation", err)
	}
	staleID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	stale, err := exec.Prepare(ctx, staleID, 1)
	if err != nil {
		t.Fatal("prepare genuine competing predecessor", err)
	}
	result, err := exec.Execute(ctx, command)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 1 || result.Feature.AfterVersion != 2 {
		t.Fatal("real native cache revision did not commit", err, result.Outcome)
	}
	selection, err := exec.CurrentReset(ctx, id)
	if err != nil || !selection.Valid() || selection.Version() != 2 || selection.ProfileID() != cfg.Authority.config.ProfileID || selection.TenantID() != cfg.Authority.config.TenantID || selection.CommandID() != id {
		t.Fatal("committed current selection lost original scope", err)
	}
	if denied, err := exec.Execute(ctx, stale); err == nil || denied.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("actual stale native CAS committed", err)
	}
	var revision string
	var history, outbox int
	if err := pool.Raw().QueryRow(ctx, `SELECT revision::text FROM risk_store.hibp_cache_profiles`).Scan(&revision); err != nil || revision != "2" {
		t.Fatal("native profile revision", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.hibp_cache_resets`).Scan(&history); err != nil || history != 1 {
		t.Fatal("native retained effect missing", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(id))
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1 AND canonical_event_id=$2`, raw, string(selection.EventID())).Scan(&outbox); err != nil || outbox != 1 {
		t.Fatal("canonical event was not retained by real outbox owner", err)
	}
	if again, err := exec.Execute(ctx, command); err != nil || again.Outcome != identity.CommitOutcomeCommitted || again.Feature.AfterVersion != 2 {
		t.Fatal("original retry changed outcome", err)
	}
	newID, _ := identity.NewCommandID()
	if _, err := exec.Prepare(ctx, newID, 1); err == nil {
		t.Fatal("stale predecessor admitted another reset")
	}
	deniedConfig := cfg
	deniedConfig.Coordinator.AdmissionPolicy = &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: siteFixturePolicy{caller: cfg.Caller, deny: true}}
	deniedConfig.Coordinator.QueryPolicy = deniedConfig.Coordinator.AdmissionPolicy
	denied, err := NewHIBPCacheResetExecutor(deniedConfig)
	if err != nil {
		t.Fatal(err)
	}
	if selected, err := denied.CurrentReset(ctx, id); err == nil || selected.Valid() {
		t.Fatal("denied current caller obtained cache-reset selection")
	}
	nextID, _ := identity.NewCommandID()
	next, err := exec.Prepare(ctx, nextID, 2)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := exec.Execute(ctx, next); err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature.AfterVersion != 3 {
		t.Fatal("successive native reset", err)
	}
	if selected, err := exec.CurrentReset(ctx, id); err == nil || selected.Valid() {
		t.Fatal("historical reset remained current authority")
	}
	if recovered, err := exec.Recover(ctx, id); err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.Feature.AfterVersion != 2 {
		t.Fatal("later reset erased original durable effect", err)
	}
}

func TestHIBPCacheResetOutboxFailureRollsBackNativeEffects(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	pool, exec, _ := hibpNativeProductionFixture(t, ctx, true)
	id, _ := identity.NewCommandID()
	command, err := exec.Prepare(ctx, id, 1)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := exec.Execute(ctx, command); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("failed real outbox suffix committed native reset")
	}
	var revision string
	var count int
	if err := pool.Raw().QueryRow(ctx, `SELECT revision::text FROM risk_store.hibp_cache_profiles`).Scan(&revision); err != nil || revision != "1" {
		t.Fatal("rollback changed native profile", err)
	}
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM risk_store.hibp_cache_resets`).Scan(&count); err != nil || count != 0 {
		t.Fatal("rollback retained false native effect", err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(id))
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1`, raw).Scan(&count); err != nil || count != 0 {
		t.Fatal("rollback retained false canonical event", err)
	}
	if selected, err := exec.CurrentReset(ctx, id); err == nil || selected.Valid() {
		t.Fatal("failed reset admitted physical cache control")
	}
}
