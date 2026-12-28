//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/jackc/pgx/v5"
)

// Only invocation wiring and failure injection are supplied here. The kernel,
// coordinator, native verifier, audit and lifecycle storage are real. This is
// intentionally not an authentication/OTP workflow or a public service proof.
type firstPasswordMaterialPhase struct {
	repository *Repository
	command    identity.Command
	intent     kernel.FirstPasswordIntent
	mode       string
	final      bool
}

func (p *firstPasswordMaterialPhase) Descriptor() kernel.ContributorDescriptor {
	return p.repository.Descriptor()
}

func (*firstPasswordMaterialPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.FirstPasswordRegistration().Operation}
}

func (p *firstPasswordMaterialPhase) FirstPassword(c identity.Command) (kernel.FirstPasswordIntent, error) {
	if c != p.command {
		return kernel.FirstPasswordIntent{}, password.ErrPasswordWork
	}
	if _, err := p.repository.firstPasswordMaterial(c, p.intent); err != nil {
		return kernel.FirstPasswordIntent{}, err
	}
	return p.intent, nil
}

func (p *firstPasswordMaterialPhase) ValidateFeatureCommand(c identity.Command, _ kernel.CommandPlan) error {
	_, err := p.FirstPassword(c)
	return err
}

func (*firstPasswordMaterialPhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, password.ErrPasswordWork
}

// AdmitFeaturePreparation binds the OTP-consuming first-password command to
// this exact feature owner before the kernel admits its input.
func (p *firstPasswordMaterialPhase) AdmitFeaturePreparation(_ context.Context, w kernel.Work, c identity.Command) error {
	if _, _, _, err := w.FeatureScope(p); err != nil {
		return err
	}
	return p.ValidateFeatureCommand(c, kernel.CommandPlan{})
}

func (p *firstPasswordMaterialPhase) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	receipt := identity.FeatureReceipt{Operation: kernel.FirstPasswordRegistration().Operation, AfterVersion: 1}
	if p.mode == "missing-material" {
		return receipt, w.CreateFirstPasswordCredential(ctx, p, c, p.intent)
	}
	owner, candidate, intent := kernel.FeatureExecutionContributor(p), c, p.intent
	switch p.mode {
	case "foreign-owner":
		owner = &firstPasswordMaterialPhase{repository: p.repository}
	case "reconstructed-command":
		s, _ := c.PasswordFirstSetFeature()
		hash, code, bearer, _ := c.PasswordFirstSetCustody()
		candidate, _ = identity.NewFeaturePasswordFirstSetCommand(s, hash, code, bearer)
	case "changed-intent":
		intent.Authority.CredentialAuthorityVersion++
	case "duplicate-kernel":
		if err := w.CreateFirstPasswordCredential(ctx, p, c, p.intent); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if err := p.repository.applyFirstPasswordMaterial(ctx, w, owner, candidate, intent); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.mode == "duplicate-material" {
		return receipt, p.repository.applyFirstPasswordMaterial(ctx, w, p, c, p.intent)
	}
	ref := p.intent.Credential
	var query string
	switch p.mode {
	case "native-failure":
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	case "removed-material":
		query = `DELETE FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2`
	case "changed-material":
		query = `UPDATE identity_password.credentials SET encoded_hash='different-retained-verifier' WHERE tenant_id=$1 AND user_id=$2`
	case "advanced-material":
		query = `UPDATE identity_password.credentials SET version=2 WHERE tenant_id=$1 AND user_id=$2`
	case "changed-authority":
		query = `UPDATE identity.users SET credential_version=credential_version+1 WHERE tenant_id=$1 AND user_id=$2`
	case "disabled-reference":
		query = `UPDATE identity.credential_references SET enabled=false WHERE tenant_id=$1 AND user_id=$2`
	}
	if query != "" {
		if _, err := w.Exec(ctx, query, string(ref.TenantID), string(ref.UserID)); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return receipt, nil
}

func (p *firstPasswordMaterialPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	p.final = true
	if p.mode == "final-reconstructed-command" {
		s, _ := c.PasswordFirstSetFeature()
		hash, code, bearer, _ := c.PasswordFirstSetCustody()
		c, _ = identity.NewFeaturePasswordFirstSetCommand(s, hash, code, bearer)
	}
	return p.repository.checkFirstPasswordMaterialCommit(ctx, w, p, c, p.intent)
}

type firstPasswordMaterialAudit struct {
	*auditpg.IdentityContributor
	fail bool
}

func (a *firstPasswordMaterialAudit) PersistAudits(ctx context.Context, w kernel.Work) error {
	if err := a.IdentityContributor.PersistAudits(ctx, w); err != nil {
		return err
	}
	if a.fail {
		return identity.UnavailableError{}
	}
	return nil
}

type firstPasswordMaterialLifecycle struct {
	*lifecyclepg.Contributor
	fail bool
}

func (e *firstPasswordMaterialLifecycle) PersistLifecycle(ctx context.Context, w kernel.Work) error {
	if err := e.Contributor.PersistLifecycle(ctx, w); err != nil {
		return err
	}
	if e.fail {
		return identity.UnavailableError{}
	}
	return nil
}

func TestFirstPasswordMaterialPostgres(t *testing.T) {
	ctx, pool, directory := firstPasswordMaterialDatabase(t)
	_, _, _, policy := firstPasswordMaterialFixture(t)
	repository, err := NewRepository(pool, Config{MaximumDuration: time.Second, HashPolicy: policy})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := primitive.New(policy)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := engine.Hash(ctx, []byte("synthetic-initial-password"))
	if err != nil {
		t.Fatal("synthetic material unavailable")
	}
	for _, mode := range []string{"commit", "banned", "stale-epoch", "existing-enabled", "existing-disabled", "existing-expired", "legacy-conflicting-material", "foreign-owner", "reconstructed-command", "changed-intent", "duplicate-kernel", "duplicate-material", "missing-material", "native-failure", "audit-failure", "outbox-failure", "removed-material", "changed-material", "advanced-material", "changed-authority", "disabled-reference", "final-reconstructed-command"} {
		t.Run(mode, func(t *testing.T) {
			s, intent, _, _ := firstPasswordMaterialFixture(t)
			user, err := identity.NewSubjectID()
			if err != nil {
				t.Fatal(err)
			}
			intent.Credential.UserID = identity.UserID(user)
			s.Binding.UserID, s.Binding.ActorID = identity.UserID(user), identity.ActorID(user)
			s.Fields, err = kernel.FirstPasswordFields(intent)
			if err != nil {
				t.Fatal(err)
			}
			c := firstPasswordMaterialCommand(t, s, hash)
			p := &firstPasswordMaterialPhase{repository: repository, command: c, intent: intent, mode: mode}
			status, epoch := "active", "13"
			if mode == "banned" {
				status = "banned"
			}
			if mode == "stale-epoch" {
				epoch = "14"
			}
			b := s.Binding
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version,identifier_version,credential_version) VALUES($1,$2,$3,101,7,11,$4::numeric)`, string(b.TenantID), string(b.UserID), status, epoch); err != nil {
				t.Fatal(err)
			}
			priorReference := strings.HasPrefix(mode, "existing-") || mode == "legacy-conflicting-material"
			if priorReference {
				kind, owner := int16(1), "identity/password"
				if mode == "legacy-conflicting-material" {
					kind, owner = 2, "passkey"
				}
				var expiry *time.Time
				if mode == "existing-expired" {
					past := time.Now().UTC().Add(-time.Hour)
					expiry = &past
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled,expires_at) VALUES($1,$2,'retained-other-id',$3,$4,9,$5,$6)`, string(b.TenantID), string(b.UserID), kind, owner, mode != "existing-disabled", expiry); err != nil {
					t.Fatal(err)
				}
				if mode == "legacy-conflicting-material" {
					if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash) VALUES($1,$2,'retained-other-id',9,'argon2id',$3)`, string(b.TenantID), string(b.UserID), hash.String()); err != nil {
						t.Fatal(err)
					}
				}
			}
			audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
			if err != nil {
				t.Fatal(err)
			}
			outbox, err := lifecyclepg.NewContributor()
			if err != nil {
				t.Fatal(err)
			}
			otp := &firstPasswordMaterialOTP{command: c}
			registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, &firstPasswordMaterialAudit{IdentityContributor: audits, fail: mode == "audit-failure"}, &firstPasswordMaterialLifecycle{Contributor: outbox, fail: mode == "outbox-failure"}, p, otp})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := kernel.NewCoordinator(pool, registry, kernel.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
			if err != nil {
				t.Fatal(err)
			}
			plan := firstPasswordMaterialPlan(t, b, registry.Descriptors())
			// First-password execution enlists the consuming OTP owner; the
			// generic preparation path refuses it.
			plan, err = prepareFirstPasswordMaterialOTP(ctx, pool, coordinator, otp, b, plan)
			if err != nil {
				t.Fatal("first-password preparation", err)
			}
			reservation, _, err := coordinator.ReserveOTPCommand(ctx, b, c, plan)
			if err != nil {
				t.Fatal("first-password reservation", err)
			}
			w, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal("first-password transaction", err)
			}
			defer coordinator.Abort(w, identity.UnavailableError{})
			result, err := coordinator.ApplyFeature(ctx, w, c)
			if err == nil {
				result, err = coordinator.Commit(w, result)
			} else {
				result, err = coordinator.Abort(w, err)
			}
			committed := mode == "commit"
			if committed && (err != nil || result.Outcome != identity.CommitOutcomeCommitted || !p.final) {
				t.Fatal("native first-password material did not commit", err)
			}
			wantOutcome := identity.CommitOutcomeNotCommitted
			if mode == "audit-failure" {
				// The injected durable writer fails both success persistence and
				// the detached terminal-failure audit. Domain rollback is still
				// required; no acknowledged terminal receipt may be fabricated.
				wantOutcome = identity.CommitOutcomeUnknown
			}
			if !committed && (err == nil || result.Outcome != wantOutcome) {
				t.Fatalf("first-password failure receipt: outcome=%d error=%v", result.Outcome, err)
			}
			var refs, materials, auditRows, events int
			commandID, _ := base64.RawURLEncoding.DecodeString(string(b.CommandID))
			if err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3),
(SELECT count(*) FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2 AND credential_id=$3),
(SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$4),
(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$4)`, string(b.TenantID), string(b.UserID), b.RecordID, commandID).Scan(&refs, &materials, &auditRows, &events); err != nil {
				t.Fatal("first-password state read", err)
			}
			want := 0
			if committed {
				want = 1
			}
			wantAudit := 1
			if mode == "audit-failure" {
				wantAudit = 0
			}
			if refs != want || materials != want || auditRows != wantAudit || events != want {
				t.Fatalf("first-password effect counts: refs=%d materials=%d audits=%d lifecycle=%d wanted-domain=%d wanted-audit=%d", refs, materials, auditRows, events, want, wantAudit)
			}
			var state string
			if err := pool.Raw().QueryRow(ctx, `SELECT state FROM identity.commands WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(b.TenantID), b.OperationID, commandID).Scan(&state); err != nil {
				t.Fatal("original first-password journal read", err)
			}
			wantState := "aborted"
			if committed {
				wantState = "committed"
			} else if mode == "audit-failure" {
				wantState = "pending"
			}
			if state != wantState {
				t.Fatal("first-password journal contradicts terminal durability", state, wantState)
			}
			if wantAudit == 1 {
				var wire []byte
				if err := pool.Raw().QueryRow(ctx, `SELECT a.canonical_record FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.command_id=$1`, commandID).Scan(&wire); err != nil {
					t.Fatal("original first-password audit read", err)
				}
				record, parseErr := audit.ParseCanonicalJSON(wire, audit.DefaultLimits())
				if parseErr != nil {
					t.Fatal("original first-password audit is invalid", parseErr)
				}
				if committed {
					if record.Outcome() != audit.OutcomeSucceeded {
						t.Fatal("committed first password lacks success audit")
					}
				} else {
					outcome, reason := audit.OutcomeFailed, "provider_unavailable"
					var forbidden identity.ForbiddenError
					var conflict identity.ConflictError
					if errors.As(err, &forbidden) {
						outcome, reason = audit.OutcomeDenied, "not_authorized"
					} else if errors.As(err, &conflict) {
						outcome, reason = audit.OutcomeDenied, "conflict"
					}
					attrs := record.Attributes()
					if record.Outcome() != outcome || record.ReasonCode() != reason || !record.Changes().NoChange() || attrs["aggregate.before_version"] != "0" || attrs["aggregate.after_version"] != "0" {
						t.Fatal("denied first password lacks its exact no-change classified terminal audit")
					}
				}
			}
			var originalUser bool
			if err := pool.Raw().QueryRow(ctx, `SELECT status=$3 AND version=101 AND authority_version=7 AND identifier_version=11 AND credential_version=$4::numeric FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(b.TenantID), string(b.UserID), status, epoch).Scan(&originalUser); err != nil || !originalUser {
				t.Fatal("first password changed existing user or security epochs")
			}
			if mode == "legacy-conflicting-material" {
				var unchanged bool
				if err := pool.Raw().QueryRow(ctx, `SELECT version=9 AND credential_id='retained-other-id' AND encoded_hash=$3 FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2`, string(b.TenantID), string(b.UserID), hash.String()).Scan(&unchanged); err != nil || !unchanged {
					t.Fatal("legacy conflicting material was replaced")
				}
			}
			if !committed {
				return
			}
			stored, err := repository.ReadPasswordCredential(ctx, password.CredentialKey{TenantID: b.TenantID, SubjectID: b.UserID})
			if err != nil || stored.EncodedHash().String() != hash.String() || stored.Authority().Credential.Version != 1 {
				t.Fatal("initial verifier was changed or is unreadable")
			}
			matched, err := engine.Verify(ctx, []byte("synthetic-initial-password"), stored.EncodedHash().String())
			if err != nil || !matched.Match() {
				t.Fatal("committed initial verifier is unusable")
			}
		})
	}
}

func firstPasswordMaterialPlan(t *testing.T, b identity.CommandBinding, contributors []kernel.ContributorDescriptor) kernel.CommandPlan {
	t.Helper()
	registration := kernel.FirstPasswordRegistration()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: b.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "credential", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "credential", "aggregate.id": b.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, registration.Operation, "credential", seed)
	if err != nil {
		t.Fatal(err)
	}
	return kernel.CommandPlan{Contributors: contributors, Feature: &registration, SubjectType: "credential", Lifecycle: &kernel.LifecyclePlan{EventType: "password.set.v1", AfterVersion: 1}, Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}
}

func firstPasswordMaterialDatabase(t *testing.T) (context.Context, *database.Pool, *kernel.Repository) {
	t.Helper()
	port, file := os.Getenv("IDENTITY_REFERENCE_POSTGRES_PORT"), os.Getenv("IDENTITY_REFERENCE_PASSWORD_FILE")
	material, err := os.ReadFile(file)
	if err != nil || port == "" {
		t.Fatal("disposable primary required")
	}
	endpoint := &url.URL{Scheme: "postgres", User: url.UserPassword("postgres", strings.TrimSpace(string(material))), Host: net.JoinHostPort("127.0.0.1", port), Path: "/identity_test", RawQuery: "sslmode=disable"}
	clear(material)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	t.Cleanup(cancel)
	baseDSN := endpoint.String()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	name := "first_password_material_" + string(id)
	fixture := pgx.Identifier{name}.Sanitize()
	admin, err := pgx.Connect(ctx, baseDSN)
	if err != nil {
		t.Fatal("fixture administration unavailable")
	}
	_, createErr := admin.Exec(ctx, "CREATE DATABASE "+fixture)
	closeErr := admin.Close(ctx)
	if createErr != nil || closeErr != nil {
		t.Fatal("isolated fixture creation failed")
	}
	rolesReserved := false
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		admin, err := pgx.Connect(cleanup, baseDSN)
		if err != nil {
			t.Error("fixture cleanup connection unavailable")
			return
		}
		_, dropErr := admin.Exec(cleanup, "DROP DATABASE "+fixture)
		if dropErr == nil && rolesReserved {
			_, dropErr = admin.Exec(cleanup, "DROP ROLE audit_writer, audit_reader, audit_retention")
		}
		closeErr := admin.Close(cleanup)
		if dropErr != nil || closeErr != nil {
			t.Error("isolated fixture cleanup failed")
		}
	})
	endpoint.Path = "/" + name
	pool, err := database.Connect(ctx, database.Config{DSN: endpoint.String(), MaxConns: 4})
	if err != nil {
		t.Fatal("primary unavailable")
	}
	if err := kernel.ResolveIssuancePrivacy(ctx, pool); err != nil {
		t.Fatal("resolve issuance privacy", err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if pool.Close(cleanup) != nil {
			t.Error("fixture pool cleanup failed")
		}
	})
	base := kernel.CredentialReplacementMigrationSource{Base: kernel.CredentialMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	for _, source := range []migrations.Source{kernel.DirectoryAuthorityMigrationSource{Base: base, Version: 13, GlobalAuthorityID: "first-password-fixture", TenantIDs: []identity.TenantID{"tenant"}}, MigrationSource{}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("fixture migration source", err)
		}
		for _, m := range history {
			if _, err := pool.Raw().Exec(ctx, m.UpSQL()); err != nil {
				t.Fatal("fixture migration execution", err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal("fixture audit installation", err)
	}
	rolesReserved = true
	for _, source := range []fs.FS{auditpg.Migrations(), outboxpg.Migrations(), lifecyclepg.Migrations()} {
		files, err := fs.ReadDir(source, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			wire, err := fs.ReadFile(source, file.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Raw().Exec(ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
				t.Fatal("fixture effects installation", err)
			}
		}
	}
	directory, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, pool, directory
}
