//go:build integration

package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"os"
	"reflect"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func TestCaptchaConfigurationSuccessorNativeProduction(t *testing.T) {
	variants := []string{"original-recovery-after-successor", "outbox-rollback", "with-secret-schema", "upgrade-existing-history", "legacy-disable-terminal"}
	if os.Getenv("IDENTITY_CAPTCHA_SUCCESSOR_QUERY_EVIDENCE") == "1" {
		variants = append(variants, "query-evidence")
	}
	for _, variant := range variants {
		t.Run(variant, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			initial, successor, key := configurationSuccessorFixture(t)
			sources := []migrations.Source{CaptchaSiteConfigurationMigrationSource{Schema: initial.site.config.Schema, Version: 60}, CaptchaSiteVerifierProvisioningSource{Change: initial, Version: 61}}
			if variant == "with-secret-schema" || variant == "legacy-disable-terminal" {
				sources = append(sources, CaptchaSiteSecretMigrationSource{Schema: initial.site.config.Schema, Version: 70})
			}
			upgrade := CaptchaSiteConfigurationSuccessorMigrationSource{Schema: initial.site.config.Schema, Version: 80, ValidationVersion: 81}
			if variant != "upgrade-existing-history" {
				sources = append(sources, upgrade)
			}
			pool, cfg := siteFixtureWithProvisioning(t, ctx, true, sources)
			queryEvidence := variant == "query-evidence"
			if queryEvidence {
				pool = captchaSuccessorEvidencePool(t, ctx, pool)
			}
			caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, Tenant: authorization.TenantID(cfg.TenantID), Action: authorization.Action(identity.CaptchaSiteConfigurationChangeOperation().OperationID), Resource: authorization.Resource{Type: kernel.CaptchaSiteResource, ID: authorization.ResourceID(cfg.SiteID)}}}
			scope := authority.AuthorityScope{TenantID: caller.Request.Tenant, PolicyNamespace: cfg.AuthorityNamespace, SubjectID: caller.Request.Subject.ID}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = authority.InitializeAuthority(ctx, tx, scope, time.Second); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			policy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: siteFixturePolicy{caller: caller}}
			coordinator := kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: policy, AdmissionPolicy: policy}
			audit, err := auditpg.NewIdentityContributor(auditpg.Config{})
			if err != nil {
				t.Fatal(err)
			}
			outbox, err := identityoutbox.NewContributor()
			if err != nil {
				t.Fatal(err)
			}
			newExecutor := func(change *CaptchaSiteConfigurationChange, fail bool) *CaptchaSiteConfigurationChangeExecutor {
				t.Helper()
				var lifecycle kernel.LifecycleContributor = outbox
				if fail {
					lifecycle = configurationOutboxFailure{outbox}
				}
				executor, err := NewCaptchaSiteConfigurationChangeExecutor(CaptchaSiteConfigurationChangeExecutorConfig{Pool: pool, Change: change, Audit: audit, Lifecycle: lifecycle, Coordinator: coordinator, Caller: caller, RetentionPolicyVersion: 1})
				if err != nil {
					t.Fatal(err)
				}
				return executor
			}
			first, next := newExecutor(initial, false), newExecutor(successor, variant == "outbox-rollback")
			prepare := func(executor *CaptchaSiteConfigurationChangeExecutor) (identity.CommandID, identity.Command) {
				t.Helper()
				id, _ := identity.NewCommandID()
				command, err := executor.Prepare(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				return id, command
			}
			if variant == "legacy-disable-terminal" {
				disablingCaller := caller.Clone()
				disablingCaller.Request.Action = authorization.Action(identity.CaptchaSiteDisableOperation().OperationID)
				disablingPolicy := &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: siteFixturePolicy{caller: disablingCaller}}
				disablingCoordinator := coordinator
				disablingCoordinator.QueryPolicy, disablingCoordinator.AdmissionPolicy = disablingPolicy, disablingPolicy
				disable, err := NewCaptchaSiteDisableExecutor(CaptchaSiteDisableExecutorConfig{Pool: pool, Authority: initial.site, Audit: audit, Lifecycle: outbox, Coordinator: disablingCoordinator, Caller: disablingCaller, RetentionPolicyVersion: 1})
				if err != nil {
					t.Fatal(err)
				}
				id, _ := identity.NewCommandID()
				command, err := disable.Prepare(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if result, err := disable.Execute(ctx, command); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("legacy disable on expanded mixed schema", err)
				}
				_, command = prepare(next)
				if result, err := next.Execute(ctx, command); err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("successor revived disabled site", err)
				}
				var revision string
				var enabled bool
				var count int
				if err := pool.Raw().QueryRow(ctx, `SELECT revision::text,enabled,(SELECT count(*) FROM risk_store.captcha_configuration_effects) FROM risk_store.captcha_site_authority`).Scan(&revision, &enabled, &count); err != nil || revision != "2" || enabled || count != 0 {
					t.Fatal("disabled authority was not terminal", err)
				}
				return
			}
			firstID, firstCommand := prepare(first)
			_, staleInitial := prepare(first)
			if variant != "upgrade-existing-history" {
				_, prematureSuccessor := prepare(next)
				if result, err := next.Execute(ctx, prematureSuccessor); err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("selected successor skipped the existing revision-one owner", err)
				}
			}
			firstResult, err := first.Execute(ctx, firstCommand)
			if err != nil || firstResult.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("original A to B configuration", err)
			}
			if variant == "upgrade-existing-history" {
				var legacyFunction string
				if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_functiondef('risk_store.captcha_site_disable_only()'::regprocedure)`).Scan(&legacyFunction); err != nil {
					t.Fatal(err)
				}
				ms, err := upgrade.Load(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, migration := range ms {
					tx, err := pool.Raw().Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := tx.Exec(ctx, migration.UpSQL()); err != nil {
						_ = tx.Rollback(ctx)
						t.Fatal("forward upgrade of existing configuration history", err)
					}
					if err := tx.Commit(ctx); err != nil {
						t.Fatal(err)
					}
				}
				var preservedFunction string
				if err := pool.Raw().QueryRow(ctx, `SELECT pg_get_functiondef('risk_store.captcha_site_disable_only()'::regprocedure)`).Scan(&preservedFunction); err != nil || preservedFunction != legacyFunction {
					t.Fatal("schema upgrade changed existing disable/configuration/secret transition guard", err)
				}
				if recovered, err := first.Recover(ctx, firstID); err != nil || !reflect.DeepEqual(recovered, firstResult) {
					t.Fatal("schema upgrade lost existing original result", err)
				}
			}
			checkCurrent := func(change *CaptchaSiteConfigurationChange, custody risk.CaptchaEvidenceCustody, want bool) {
				t.Helper()
				repository, err := NewRepository(Config{Schema: cfg.Schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, CaptchaSiteConfiguration: change})
				if err != nil {
					t.Fatal(err)
				}
				binding := risk.CaptchaReplayBinding{Flow: risk.FlowContextInput{Tenant: string(cfg.TenantID)}, Provider: cfg.Provider, Site: cfg.Site, APIProfile: cfg.APIProfile, ConfigurationVersion: cfg.ConfigurationVersion}
				if enabled, err := repository.primaryCaptchaSiteEnabled(ctx, pool, binding); err != nil || enabled != want {
					t.Fatal("selected verifier does not follow exact current configuration", err, enabled, want)
				}
			}
			checkCurrent(successor, successor.current, true)
			checkCurrent(successor, successor.next, false)
			nextID, nextCommand := prepare(next)
			if queryEvidence {
				measureCaptchaSuccessorQueries(t, ctx, pool, next)
				if _, err := pool.Raw().Exec(ctx, `SELECT 1 /* captcha_successor_execute_begin */`); err != nil {
					t.Fatal(err)
				}
			}
			started := time.Now()
			nextResult, nextErr := next.Execute(ctx, nextCommand)
			if queryEvidence {
				t.Logf("complete native selected Execute: %s; count server statements between the dedicated markers (Work uses raw extended ExecParams)", time.Since(started))
				if _, err := pool.Raw().Exec(ctx, `SELECT 1 /* captcha_successor_execute_end */`); err != nil {
					t.Fatal(err)
				}
			}
			var revision string
			var binding []byte
			var effects int
			if err := pool.Raw().QueryRow(ctx, `SELECT revision::text,verifier_binding,(SELECT count(*) FROM risk_store.captcha_configuration_effects e WHERE e.tenant_id=s.tenant_id AND e.site_id=s.site_id) FROM risk_store.captcha_site_authority s WHERE tenant_id=$1 AND site_id=$2`, initial.site.siteArgs()[:2]...).Scan(&revision, &binding, &effects); err != nil {
				t.Fatal(err)
			}
			if variant == "outbox-rollback" {
				if nextErr == nil || nextResult.Outcome != identity.CommitOutcomeNotCommitted || revision != "2" || effects != 0 || !bytes.Equal(binding, initial.after.Commitment[:]) {
					t.Fatal("required canonical effect failure did not roll back successor and retained evidence", nextErr)
				}
				if recovered, err := first.Recover(ctx, firstID); err != nil || !reflect.DeepEqual(recovered, firstResult) {
					t.Fatal("rolled-back successor lost original result", err)
				}
				return
			}
			if nextErr != nil || nextResult.Outcome != identity.CommitOutcomeCommitted || revision != "3" || effects != 2 || !bytes.Equal(binding, successor.after.Commitment[:]) {
				t.Fatal("normal B to C successor did not commit with both immutable transition effects", nextErr)
			}
			checkCurrent(successor, successor.current, false)
			checkCurrent(successor, successor.next, true)
			checkCurrent(initial, initial.next, false)
			if result, err := first.Execute(ctx, staleInitial); err == nil || result.Outcome != identity.CommitOutcomeNotCommitted {
				t.Fatal("new legacy command reused revision-three current authority", err)
			}
			for index, original := range []struct {
				owner   *CaptchaSiteConfigurationChange
				id      identity.CommandID
				command identity.Command
				result  identity.CommandResult
			}{{initial, firstID, firstCommand, firstResult}, {successor, nextID, nextCommand, nextResult}} {
				// Fresh executor composition must recover the same original command,
				// not reconstruct a new event from the current revision-three row.
				executor := newExecutor(original.owner, false)
				raw, _ := base64.RawURLEncoding.DecodeString(string(original.id))
				before := configurationSuccessorSnapshot(t, ctx, pool, initial, raw)
				if retry, err := executor.Execute(ctx, original.command); err != nil || !reflect.DeepEqual(retry, original.result) {
					t.Fatal("original execute after successor changed retained result", index, err)
				}
				if recovered, err := executor.Recover(ctx, original.id); err != nil || !reflect.DeepEqual(recovered, original.result) {
					t.Fatal("original recovery after successor lost participant evidence", index, err)
				}
				if configurationSuccessorSnapshot(t, ctx, pool, initial, raw) != before {
					t.Fatal("original retry duplicated audit/lifecycle or changed result metadata")
				}
				var payload []byte
				if err := pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id WHERE b.command_id=$1`, raw).Scan(&payload); err != nil {
					t.Fatal(err)
				}
				event, err := identity.ParseLifecycleEnvelopeV1(payload)
				if err != nil {
					t.Fatal(err)
				}
				record := event.Record()
				if record.Schema != identity.LifecycleCaptchaConfigurationChangedV1 || record.CommandID != original.id || record.ConfigurationChanged.BeforeVersion != uint64(index+1) || record.AggregateVersion != uint64(index+2) {
					t.Fatal("canonical event was not bound to its original configuration transition")
				}
			}
			for _, mutation := range []string{`UPDATE risk_store.captcha_configuration_effects SET after_revision=after_revision`, `DELETE FROM risk_store.captcha_configuration_effects`, `UPDATE risk_store.captcha_site_authority SET revision=4`, `UPDATE risk_store.captcha_site_authority SET enabled=false`} {
				if _, err := pool.Raw().Exec(ctx, mutation); err == nil {
					t.Fatal("immutable configuration history or bounded successor authority widened")
				}
			}
		})
	}
}
