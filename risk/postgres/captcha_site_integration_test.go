//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	identityoutbox "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// This same-Work fixture proves native canonical staging and rollback, not
// production outbox interoperability. The production adapter is a separate pin.
type siteFixtureOutbox struct {
	fail bool
}

func (*siteFixtureOutbox) Descriptor() kernel.ContributorDescriptor {
	return (&issuanceOutbox{}).Descriptor()
}
func (*siteFixtureOutbox) CanonicalCaptchaSiteLifecycleSchema() identity.LifecycleEventSchemaV1 {
	return identity.LifecycleCaptchaSiteDisabledV1
}
func (o *siteFixtureOutbox) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	events, err := w.StagedLifecycle()
	if err != nil {
		return err
	}
	for _, e := range events {
		var wire []byte
		var id any
		if e.EventType == string(identity.LifecycleCaptchaSiteDisabledV1) {
			if !e.CanonicalEnvelope.Valid() {
				return identity.UnavailableError{}
			}
			wire, err = e.CanonicalEnvelope.MarshalBinary()
			if err != nil {
				return err
			}
			r := e.CanonicalEnvelope.Record()
			v := string(r.EventID)
			id = v
			if r.AggregateID != identity.SubjectID(e.SubjectID) || r.AggregateVersion != e.AfterVersion || r.SiteDisabled.BeforeVersion != e.BeforeVersion || r.CommandID != e.CommandID || r.TenantID != e.TenantID || r.OccurredAtMicroseconds != e.OccurredAt.UnixMicro() {
				return identity.UnavailableError{}
			}
		}
		if _, err = w.Exec(ctx, `INSERT INTO public.risk_outbox(event_id,command_id,event_type,subject_id,subject_type,canonical_id,payload) VALUES($1,$2,$3,$4,$5,$6,$7)`, e.ID, string(e.CommandID), e.EventType, e.SubjectID, e.SubjectType, id, wire); err != nil {
			return err
		}
	}
	if o.fail {
		return identity.UnavailableError{}
	}
	return nil
}
func (*siteFixtureOutbox) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return issuanceEffect(ctx, w, "public.risk_outbox")
}

type siteFixturePolicy struct {
	caller     authorization.DecisionContext
	deny, fail bool
}

func (p siteFixturePolicy) Decide(_ context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	if p.fail {
		return authorization.Decision{}, errors.New("fixture policy unavailable")
	}
	r, w := dc.Request, p.caller.Request
	out := authorization.Deny
	if !p.deny && dc.PolicyRevision == p.caller.PolicyRevision && r.Subject.ID == w.Subject.ID && r.Subject.Kind == w.Subject.Kind && r.Tenant == w.Tenant && r.Action == w.Action && r.Resource.Type == w.Resource.Type && r.Resource.ID == w.Resource.ID {
		out = authorization.Allow
	}
	return authorization.Decision{Outcome: out, Revision: p.caller.PolicyRevision}, nil
}

func siteFixture(t *testing.T, ctx context.Context, production bool) (*database.Pool, CaptchaSiteAuthorityConfig) {
	return siteFixtureWithProvisioning(t, ctx, production, nil)
}

func siteFixtureWithProvisioning(t *testing.T, ctx context.Context, production bool, provisioning []migrations.Source) (*database.Pool, CaptchaSiteAuthorityConfig) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN")
	cfg, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || cfg.Host != "127.0.0.1" || cfg.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	admin, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := identity.NewSubjectID()
	name := "captcha_site_" + string(id)
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Vet first, so the drop keeps its own cleanup budget.
		vetRiskDatabase(t, name)
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			t.Error(err)
		}
		if production {
			if _, err := admin.Exec(cleanup, "DROP ROLE IF EXISTS audit_writer,audit_reader,audit_retention"); err != nil {
				t.Error(err)
			}
		}
		_ = admin.Close(cleanup)
	})
	a := siteAuthorityConfig()
	a.PolicyVersion = 3
	sources := []migrations.Source{kernel.MigrationSource{}, MigrationSource{Schema: a.Schema, Version: 20}, CaptchaMigrationSource{Schema: a.Schema, Version: 40}, CaptchaScopeMigrationSource{Schema: a.Schema, Version: 41}, CaptchaUseMigrationSource{Schema: a.Schema, Version: 42}, CaptchaSiteAuthorityMigrationSource{Schema: a.Schema, Version: 50}}
	if provisioning == nil {
		provisioning = []migrations.Source{CaptchaSiteProvisioningSource{Config: a, Version: 51}}
	}
	sources = append(sources, provisioning...)
	for _, source := range sources {
		ms, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range ms {
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, m.UpSQL()); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal("migration", m.Name(), err)
			}
			if err = tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	m, err := authority.AuthoritySchemaMigration(52)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, m.Up); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Raw().Exec(ctx, `CREATE TABLE public.risk_audit(event_id text PRIMARY KEY,command_id text NOT NULL,record jsonb);CREATE TABLE public.risk_outbox(event_id text PRIMARY KEY,command_id text NOT NULL,event_type text NOT NULL,subject_id text NOT NULL,subject_type text NOT NULL,canonical_id text UNIQUE,payload bytea);CREATE TABLE risk_store.captcha_protected_fixture(command_id text PRIMARY KEY);`); err != nil {
		t.Fatal(err)
	}
	if production {
		installSiteProductionEffects(t, ctx, pool)
	}
	return pool, a
}

func TestCaptchaSiteDisableNative(t *testing.T) {
	testCaptchaSiteDisableNative(t, false)
}
func TestCaptchaSiteDisableNativeProduction(t *testing.T) {
	testCaptchaSiteDisableNative(t, true)
}
func testCaptchaSiteDisableNative(t *testing.T, production bool) {
	for _, variant := range []string{"happy-current-denial", "audit-rollback", "outbox-rollback", "original-known-noncommit", "original-busy-retry"} {
		t.Run(variant, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			pool, cfg := siteFixture(t, ctx, production)
			site, err := NewCaptchaSiteAuthority(cfg)
			if err != nil {
				t.Fatal(err)
			}
			caller := authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AwMDAwMDAwMDAwMDAwMDAw"}, Tenant: authorization.TenantID(cfg.TenantID), Action: authorization.Action(identity.CaptchaSiteDisableOperation().OperationID), Resource: authorization.Resource{Type: kernel.CaptchaSiteResource, ID: authorization.ResourceID(cfg.SiteID)}}}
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
			cc := kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: policy, AdmissionPolicy: policy}
			var audits kernel.AuditContributor = &issuanceAudit{fail: variant == "audit-rollback"}
			var outbox kernel.LifecycleContributor = &siteFixtureOutbox{fail: variant == "outbox-rollback"}
			if production {
				a, err := auditpg.NewIdentityContributor(auditpg.Config{})
				if err != nil {
					t.Fatal(err)
				}
				o, err := identityoutbox.NewContributor()
				if err != nil {
					t.Fatal(err)
				}
				audits, outbox = a, o
				if variant == "audit-rollback" {
					audits = captchaProductionAuditFailure{audits}
				}
				if variant == "outbox-rollback" {
					outbox = siteProductionOutboxFailure{o}
				}
			}
			exec, err := NewCaptchaSiteDisableExecutor(CaptchaSiteDisableExecutorConfig{Pool: pool, Authority: site, Audit: audits, Lifecycle: outbox, Coordinator: cc, Caller: caller, RetentionPolicyVersion: 1})
			if err != nil {
				t.Fatal("selected owner", err)
			}
			legacy := CaptchaSiteDisableExecutorConfig{Pool: pool, Authority: site, Audit: audits, Lifecycle: &issuanceOutbox{}, Coordinator: cc, Caller: caller, RetentionPolicyVersion: 1}
			if _, err = NewCaptchaSiteDisableExecutor(legacy); err == nil {
				t.Fatal("legacy adapter silently selected")
			}
			id, _ := identity.NewCommandID()
			command, err := exec.Prepare(ctx, id)
			if err != nil {
				t.Fatal("original preparation", err)
			}
			if variant == "original-known-noncommit" || variant == "original-busy-retry" {
				s, _ := command.Feature()
				p, err := exec.plan(command)
				if err != nil {
					t.Fatal(err)
				}
				_, observed, err := exec.coordinator.ReserveCommand(ctx, s.Binding, command, p)
				if err != nil || observed.Outcome != identity.CommitOutcomeInProgress {
					t.Fatal("original claim", err)
				}
				raw, _ := base64.RawURLEncoding.DecodeString(string(id))
				if variant == "original-known-noncommit" {
					if _, err = pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, raw); err != nil {
						t.Fatal(err)
					}
					observed, err = exec.Recover(ctx, id)
					if observed.Outcome != identity.CommitOutcomeNotCommitted {
						t.Fatal("unchanged primary site did not prove original noncommit", err, observed.Outcome)
					}
					if err != nil {
						var dependency identity.UnavailableError
						if !errors.As(err, &dependency) {
							t.Fatal("unexpected noncommit error class", err)
						}
					}
				}
				before := siteRetrySnapshot(t, ctx, pool, raw, production)
				retry, retryErr := exec.Execute(ctx, command)
				if retry.Outcome != observed.Outcome || retry.Validate() != nil {
					t.Fatalf("original observed retry lost: want outcome %d, got %d: %v", observed.Outcome, retry.Outcome, retryErr)
				}
				if reflect.TypeOf(retryErr) != reflect.TypeOf(err) {
					t.Fatal("observed retry changed the original failure class", retryErr, err)
				}
				if observed.Outcome == identity.CommitOutcomeInProgress {
					if retry.RetryAfter <= 0 || retry.RetryAfter > observed.RetryAfter {
						t.Fatal("busy retry changed the original bounded lease")
					}
					observed.RetryAfter, retry.RetryAfter = 0, 0
				}
				if !reflect.DeepEqual(retry, observed) {
					t.Fatal("observed retry changed original receipt metadata")
				}
				if after := siteRetrySnapshot(t, ctx, pool, raw, production); after != before {
					t.Fatal("observed retry mutated original claim, journal, site or effects")
				}
				changed, err := site.PrepareDisable(exec.binding(id), 1)
				if err != nil {
					t.Fatal(err)
				}
				conflict, conflictErr := exec.Execute(ctx, changed)
				var mismatch identity.ConflictError
				if conflict.Outcome != identity.CommitOutcomeConflict || !errors.As(conflictErr, &mismatch) {
					t.Fatal("changed fingerprint replayed original observation", conflict.Outcome, conflictErr)
				}
				if after := siteRetrySnapshot(t, ctx, pool, raw, production); after != before {
					t.Fatal("changed retry mutated retained original state")
				}
				for _, currentFailure := range []string{"denied", "unavailable"} {
					blockedConfig := cc
					blockedConfig.AdmissionPolicy = &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: siteFixturePolicy{caller: caller, deny: currentFailure == "denied", fail: currentFailure == "unavailable"}}
					blocked, err := NewCaptchaSiteDisableExecutor(CaptchaSiteDisableExecutorConfig{Pool: pool, Authority: site, Audit: audits, Lifecycle: outbox, Coordinator: blockedConfig, Caller: caller, RetentionPolicyVersion: 1})
					if err != nil {
						t.Fatal(err)
					}
					result, err := blocked.Execute(ctx, command)
					if result.Outcome != identity.CommitOutcomeInvalid {
						t.Fatal("failed current admission disclosed a historical observation")
					}
					if currentFailure == "denied" {
						var denied identity.ForbiddenError
						if !errors.As(err, &denied) {
							t.Fatal("current denial changed", err)
						}
					} else {
						var unavailable identity.UnavailableError
						if !errors.As(err, &unavailable) {
							t.Fatal("current outage changed", err)
						}
					}
				}
				if after := siteRetrySnapshot(t, ctx, pool, raw, production); after != before {
					t.Fatal("failed current admission mutated retained original state")
				}
				return
			}
			if variant == "happy-current-denial" {
				// A stale publisher epoch fails inside the real same-Work authority read.
				tx, err = pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = authority.AdvanceAuthority(ctx, tx, scope, 1, time.Second); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				if err = tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if r, e := exec.Execute(ctx, command); e == nil && r.Outcome == identity.CommitOutcomeCommitted {
					t.Fatal("stale publisher disabled site")
				}
				id, _ = identity.NewCommandID()
				command, err = exec.Prepare(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
			}
			// One real existing native issuance is made before disable. No CAPTCHA
			// evidence, replay owner or command rows are seeded by this fixture.
			flow := captchaFlowFixture()
			flow.Tenant = string(cfg.TenantID)
			_, key, profile := captchaConfiguredFixture(t, flow, time.Now().UTC())
			custody, err := risk.NewCaptchaEvidenceCustody(profile)
			if err != nil {
				t.Fatal(err)
			}
			repo, err := NewRepository(Config{Schema: cfg.Schema, PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", CaptchaCustody: []risk.CaptchaEvidenceCustody{custody}, RetainCaptchaOriginal: true, CaptchaSiteAuthority: site})
			if err != nil {
				t.Fatal(err)
			}
			issueCaller := authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "captcha-service"}, Tenant: authorization.TenantID(cfg.TenantID), Action: "identity.risk.captcha-issue", Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flow.AnonymousFlow)}}}
			ic := cc
			ic.QueryPolicy = &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: &captchaFlowPolicy{flow: flow, caller: issueCaller}}
			ic.AdmissionPolicy = &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: &captchaFlowPolicy{flow: flow, caller: issueCaller, admission: true}}
			issueExec, err := NewCaptchaExecutor(CaptchaExecutorConfig{Flow: flow, Executor: ExecutorConfig{Pool: pool, Repository: repo, Audit: &issuanceAudit{}, Lifecycle: &issuanceOutbox{}, Coordinator: ic, Caller: issueCaller, PolicyID: "captcha-policy", RetentionPolicyVersion: 1}})
			if err != nil {
				t.Fatal(err)
			}
			capture := &captchaSubmissionCapture{delegate: issueExec}
			profile.Executor = capture
			profile.Clock = time.Now
			calls := 0
			verify := profile.Verify
			profile.Verify = func(ctx context.Context, r risk.CaptchaVerificationRequest) (risk.CaptchaObservation, error) {
				calls++
				return verify(ctx, r)
			}
			issuer, err := risk.NewCaptchaEvidenceIssuer(profile)
			if err != nil {
				t.Fatal(err)
			}
			trusted, err := risk.NewFlowContext(flow)
			if err != nil {
				t.Fatal(err)
			}
			issueID, _ := identity.NewCommandID()
			token := []byte("site-before-disable")
			intent, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(issueID), Flow: trusted}, token)
			if err != nil {
				t.Fatal(err)
			}
			issued, err := issuer.Issue(ctx, intent, token)
			if err != nil || issued.Outcome != risk.EvidenceCommitted {
				t.Fatal("provisioned site issuance", err)
			}
			originalPrepared := capture.prepared
			result, executeErr := exec.Execute(ctx, command)
			var revision string
			var enabled bool
			var countAudit, countOutbox int
			countsSQL := `SELECT revision::text,enabled,(SELECT count(*) FROM public.risk_audit WHERE command_id=$1 AND record->>'outcome'='1'),(SELECT count(*) FROM public.risk_outbox WHERE command_id=$1) FROM risk_store.captcha_site_authority`
			var countsArg any = string(id)
			if production {
				countsSQL = `SELECT revision::text,enabled,(SELECT count(*) FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id WHERE b.command_id=$1 AND r.outcome=1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1) FROM risk_store.captcha_site_authority`
				countsArg, _ = base64.RawURLEncoding.DecodeString(string(id))
			}
			if err = pool.Raw().QueryRow(ctx, countsSQL, countsArg).Scan(&revision, &enabled, &countAudit, &countOutbox); err != nil {
				t.Fatal(err)
			}
			if variant != "happy-current-denial" {
				if executeErr == nil && result.Outcome == identity.CommitOutcomeCommitted || revision != "1" || !enabled || countAudit != 0 || countOutbox != 0 {
					t.Fatal("failed required effect did not roll site/audit/outbox back", executeErr, revision, countAudit, countOutbox)
				}
				return
			}
			if executeErr != nil || result.Outcome != identity.CommitOutcomeCommitted || revision != "2" || enabled || countAudit != 1 || countOutbox != 1 {
				t.Fatal("atomic native disable", executeErr, result.Outcome, revision, countAudit, countOutbox)
			}
			if retry, err := exec.Execute(ctx, command); err != nil || retry.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("original retry", err)
			}
			changed, err := site.PrepareDisable(exec.binding(id), 2)
			if err != nil {
				t.Fatal(err)
			}
			if retry, err := exec.Execute(ctx, changed); err == nil && retry.Outcome == identity.CommitOutcomeCommitted {
				t.Fatal("new original event ID aliased to prior command")
			}
			freshID, _ := identity.NewCommandID()
			freshToken := []byte("site-after-disable")
			fresh, err := issuer.Prepare(risk.CaptchaEvidenceRequest{CommandID: string(freshID), Flow: trusted}, freshToken)
			if err != nil {
				t.Fatal(err)
			}
			beforeCalls := calls
			if denied, err := issuer.Issue(ctx, fresh, freshToken); denied.Outcome != risk.EvidenceDenied || denied.Evidence.Reference.Reveal() != "" || calls != beforeCalls {
				t.Error("disabled site called provider or issued new usable proof", err, calls, beforeCalls)
			}
			original, err := custody.RestoreCaptchaIssue(originalPrepared)
			if err != nil {
				t.Fatal(err)
			}
			record, err := original.Materialize(issued.Evidence.IssuedAt)
			if err != nil {
				t.Fatal(err)
			}
			assertSiteProofDenied(t, ctx, pool, repo, profile, original, record)
			outboxCountSQL := `SELECT count(*) FROM public.risk_outbox WHERE command_id=$1`
			if production {
				outboxCountSQL = `SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1`
			}
			if err = pool.Raw().QueryRow(ctx, outboxCountSQL, countsArg).Scan(&countOutbox); err != nil || countOutbox != 1 {
				t.Fatal("duplicate native lifecycle effect", err)
			}
		})
	}
}

// Every persisted owner/effect remains byte-identical across an observational
// retry. Do not print these private retained rows in diagnostics.
func siteRetrySnapshot(t *testing.T, ctx context.Context, pool *database.Pool, raw []byte, production bool) string {
	t.Helper()
	auditCount := `(SELECT count(*) FROM public.risk_audit)`
	outboxCount := `(SELECT count(*) FROM public.risk_outbox)`
	if production {
		auditCount = `(SELECT count(*) FROM audit.records)`
		outboxCount = `(SELECT count(*) FROM public.identity_outbox_bindings)`
	}
	var snapshot string
	query := `SELECT jsonb_build_array((SELECT to_jsonb(c) FROM identity.commands c WHERE command_id=$1),(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE command_id=$1),(SELECT to_jsonb(s) FROM risk_store.captcha_site_authority s),` + auditCount + `,` + outboxCount + `)::text`
	if err := pool.Raw().QueryRow(ctx, query, raw).Scan(&snapshot); err != nil {
		t.Fatal("retained retry snapshot unavailable", err)
	}
	return snapshot
}

type siteProductionOutboxFailure struct {
	kernel.CanonicalCaptchaSiteLifecycleContributor
}

func (p siteProductionOutboxFailure) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	if err := p.CanonicalCaptchaSiteLifecycleContributor.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	return identity.UnavailableError{}
}
func (p siteProductionOutboxFailure) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.CanonicalCaptchaSiteLifecycleContributor.(kernel.RecoveryContributor).RecoverParticipant(ctx, w)
}

func installSiteProductionEffects(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal(err)
	}
	for _, source := range []fs.FS{auditpg.Migrations(), outboxpg.Migrations()} {
		entries, err := fs.ReadDir(source, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			content, err := fs.ReadFile(source, entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = tx.Exec(ctx, strings.Split(string(content), "-- +migrations Down")[0]); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace("identity_outbox")
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(identityoutbox.CanonicalLifecycleMigrationSource{}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = runner.Up(ctx); err != nil {
		t.Fatal("canonical native migration modes", err)
	}
}

func assertSiteProofDenied(t *testing.T, ctx context.Context, pool *database.Pool, repo *Repository, cfg risk.CaptchaEvidenceIssuerConfig, issue risk.CaptchaEvidenceIssue, record risk.CaptchaEvidenceRecord) {
	t.Helper()
	native := &nativeCaptchaProtectedFeature{}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, &issuanceAudit{}, &issuanceOutbox{}, native, repo})
	if err != nil {
		t.Fatal(err)
	}
	coord, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: issuanceQueryPolicy{}}})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := risk.NewCaptchaEvidenceIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := risk.NewFlowContext(issue.Prepared().Binding.Replay.Flow)
	if err != nil {
		t.Fatal(err)
	}
	b := captchaCommandBinding(issue.Prepared())
	b.CommandID, _ = identity.NewCommandID()
	op := native.FeatureOperations()[0]
	b.OperationID, b.SchemaID, b.SchemaVersion, b.RecordID, b.PolicyVersion = op.OperationID, op.SchemaID, 1, "protected-target", 17
	use, err := issuer.PrecheckUse(ctx, issue, risk.CaptchaEvidenceUseRequest{CommandID: string(b.CommandID), Actor: string(b.ActorID), Flow: flow, Reference: record.Reference}, record)
	if err != nil {
		t.Fatal(err)
	}
	c, proof, err := MapCaptchaUse(use, identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{uintField("expected-version", 4)}})
	if err != nil {
		t.Fatal(err)
	}
	builder, _ := audit.NewBuilder(audit.BuilderConfig{})
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: "password.signin", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "session", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "session", "aggregate.id": b.RecordID, "aggregate.before_version": "4", "aggregate.after_version": "5", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "session", seed)
	if err != nil {
		t.Fatal(err)
	}
	p, err := coord.PrepareCommandPlan(b, c, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "session", Feature: &kernel.FeatureRegistration{Contributor: native.Descriptor(), Operation: op}, CaptchaEvidence: &proof, Lifecycle: &kernel.LifecyclePlan{EventType: "password.signed_in.v1", BeforeVersion: 4, AfterVersion: 5}, Audits: []kernel.AuditPlan{{EventType: "password.signin", SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = coord.ReserveCommand(ctx, b, c, p); err == nil {
		t.Fatal("prior committed CAPTCHA proof survived site disable")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
	var count int
	if err = pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE command_id=$1`, raw).Scan(&count); err != nil || count != 0 {
		t.Fatal("disabled proof left consumer command prefix", err)
	}
}
