//go:build integration

package postgres

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestSuppressedIssuedEvidenceIntegration(t *testing.T) {
	dsn := os.Getenv("IDENTITY_RISK_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	id, _ := identity.NewSubjectID()
	name := "risk_suppressed_" + string(id)
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		vetRiskDatabase(t, name)
		c, s := context.WithTimeout(context.Background(), 3*time.Second)
		defer s()
		if _, e := admin.Exec(c, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()); e != nil {
			t.Error("database cleanup")
		}
	}()
	config.Database = name
	db := stdlib.OpenDB(*config)
	defer db.Close()
	kernel, err := (identitypostgres.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	native := IssuanceIDMigrationSource{Base: MigrationSource{Schema: "risk_store", Version: 20}, Version: 21}
	base, err := native.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	history := issuanceHistory(append(append([]migrations.Migration(nil), kernel...), base...))
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	up := func(h issuanceHistory) {
		t.Helper()
		runner, err := migrations.NewRunner(h, backend)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = runner.Up(ctx); err != nil {
			t.Fatal("migrate", err)
		}
	}
	up(history)
	if _, err = db.ExecContext(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant','subject','active',1);CREATE TABLE public.risk_audit(event_id text PRIMARY KEY,command_id text NOT NULL,record jsonb);CREATE TABLE public.risk_outbox(event_id text PRIMARY KEY,command_id text NOT NULL,event_type text NOT NULL,subject_id text NOT NULL,subject_type text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		c, s := context.WithTimeout(context.Background(), 3*time.Second)
		defer s()
		_ = pool.Close(c)
	}()
	check := func() error { return CheckIssuedEvidenceSuppressionStorage(ctx, pool, "risk_store", time.Second) }
	if err := check(); err == nil {
		t.Fatal("unmigrated issued_evidence passed the startup check")
	}
	suppression, err := (IssuedEvidenceSuppressionMigrationSource{Base: history, Schema: "risk_store", Version: 30, ValidationVersion: 31}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	up(issuanceHistory(suppression[:len(suppression)-1]))
	if err := check(); err == nil {
		t.Fatal("unvalidated suppression passed the startup check")
	}
	up(issuanceHistory(suppression))
	if err := check(); err != nil {
		t.Fatal("migrated issued_evidence refused", err)
	}

	_, key := evaluatedIssue(t, risk.PhoneResetInitiation)
	repo, err := NewRepository(Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", SuppressedInitiation: true})
	if err != nil {
		t.Fatal(err)
	}
	read := &identitypostgres.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 1, Authorization: issuanceQueryPolicy{}}
	executorConfig := func(resource authorization.Resource) ExecutorConfig {
		return ExecutorConfig{Pool: pool, Repository: repo, Audit: &issuanceAudit{}, Lifecycle: &issuanceOutbox{}, Coordinator: identitypostgres.CoordinatorConfig{MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: read, AdmissionPolicy: read}, Caller: authorization.DecisionContext{PolicyRevision: 1, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "phone-service"}, Tenant: "tenant", Action: "identity.risk.evaluate", Resource: resource}}, PolicyID: "risk-policy", RetentionPolicyVersion: 1}
	}
	flowResource := authorization.Resource{Type: suppressedExecutorResource, ID: "preauth-transaction"}
	suppressed, err := NewSuppressedExecutor(executorConfig(flowResource))
	if err != nil {
		t.Fatal("suppressed executor", err)
	}
	if _, err := NewExecutor(executorConfig(flowResource)); err == nil {
		t.Fatal("user-bound executor accepted an anonymous-flow caller")
	}
	bound, err := NewExecutor(executorConfig(authorization.Resource{Type: "identity.user", ID: "subject"}))
	if err != nil {
		t.Fatal(err)
	}
	evaluate := func(executor risk.EvidenceExecutor, command string, subject string) (risk.PhoneEvidenceResult, error) {
		t.Helper()
		issuer, request, _ := issuanceFixture(t, risk.PhoneResetInitiation, time.Now().UTC().Truncate(time.Microsecond), command, executor, false, nil)
		request.Recovery.Binding.Subject = subject
		return issuer.Evaluate(ctx, request)
	}

	// A suppressed initiation commits subjectless evidence journaled under its
	// flow, and replays without new work.
	command, _ := identity.NewCommandID()
	got, err := evaluate(suppressed, string(command), "")
	if err != nil || got.Outcome != risk.EvidenceCommitted || got.Evidence.Purpose != "phone-password-reset-initiate" {
		t.Fatal("suppressed initiation did not commit", got.Outcome, err)
	}
	var user, row string
	if err := db.QueryRowContext(ctx, `SELECT user_id,row_to_json(e)::text FROM risk_store.issued_evidence e WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(command)).Scan(&user, &row); err != nil {
		t.Fatal(err)
	}
	if user != "" || strings.Contains(row, "+358") || strings.Contains(row, "401234567") {
		t.Fatal("suppressed evidence named a user or stored a plaintext number")
	}
	issuer, request, _ := issuanceFixture(t, risk.PhoneResetInitiation, time.Now().UTC().Truncate(time.Microsecond), string(command), suppressed, true, nil)
	request.Recovery.Binding.Subject = ""
	if replay, err := issuer.Evaluate(ctx, request); err != nil || replay.Outcome != risk.EvidenceCommitted || replay.Evidence.Reference.Reveal() != got.Evidence.Reference.Reveal() {
		t.Fatal("suppressed replay changed or reached providers", err)
	}

	// Each executor refuses the other kind of evidence.
	other, _ := identity.NewCommandID()
	if got, err := evaluate(bound, string(other), ""); err == nil && got.Outcome == risk.EvidenceCommitted {
		t.Fatal("user-bound executor committed subjectless evidence")
	}
	other, _ = identity.NewCommandID()
	if got, err := evaluate(suppressed, string(other), "subject"); err == nil && got.Outcome == risk.EvidenceCommitted {
		t.Fatal("suppressed executor committed recipient evidence")
	}
	// A suppressed executor bound to another flow never journals this request.
	foreign, err := NewSuppressedExecutor(executorConfig(authorization.Resource{Type: suppressedExecutorResource, ID: "another-preauth-flow"}))
	if err != nil {
		t.Fatal(err)
	}
	other, _ = identity.NewCommandID()
	// A flow mismatch is a loud composition fault, never a quiet denial.
	if got, err := evaluate(foreign, string(other), ""); err == nil || got.Outcome == risk.EvidenceCommitted || got.Outcome == risk.EvidenceDenied {
		t.Fatal("suppressed executor did not fail loudly for another flow", got.Outcome, err)
	}

	// Only the suppressed request bound to the evidence's own flow consumes
	// subjectless evidence; the user-bound request never does.
	var record risk.EvidenceRecord
	var intent, proof, evidence []byte
	var version int64
	if err := db.QueryRowContext(ctx, `SELECT key_version,intent_digest,proof_digest,evidence_digest,issued_at,expires_at FROM risk_store.issued_evidence WHERE command_id=decode(translate($1,'-_','+/')||'==','base64')`, string(command)).Scan(&version, &intent, &proof, &evidence, &record.IssuedAt, &record.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	record.KeyVersion, record.Reference = uint32(version), got.Evidence.Reference
	copy(record.IntentDigest[:], intent)
	copy(record.ProofDigest[:], proof)
	copy(record.EvidenceDigest[:], evidence)
	record.IssuedAt, record.ExpiresAt = record.IssuedAt.UTC(), record.ExpiresAt.UTC()
	consumer, _ := identity.NewCommandID()
	use, err := issuer.PrecheckUse(ctx, request, risk.EvidenceUseRequest{CommandID: string(consumer), Actor: "phone-service", Recovery: request.Recovery, Reference: record.Reference}, record)
	if err != nil {
		t.Fatal("subjectless evidence precheck", err)
	}
	useRepository := func(suppression bool) *Repository {
		r, err := NewRepository(Config{Schema: "risk_store", PolicyVersion: 3, EvidenceKeys: []risk.EvidenceKey{key}, EnvelopeKeys: map[string][]byte{"wrapping_v1": wrappingKey(1)}, CurrentEnvelopeKey: "wrapping_v1", SuppressedInitiation: suppression, UseIssuer: &issuer})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	suppressedOp, nativeOp := identitypostgres.PhonePasswordResetSuppressedRequestOperation(), nativeUseOperation()
	spec := func(op identity.FeatureOperation, user identity.UserID, flow string) identity.FeatureCommandSpec {
		return identity.FeatureCommandSpec{Operation: op, Binding: identity.CommandBinding{CommandID: consumer, TenantID: "tenant", UserID: user, AnonymousFlowID: flow, ActorID: "phone-service", ActorKind: authorization.SubjectServiceAccount, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "phone-policy", PolicyVersion: 1, CorrelationID: string(consumer)}}
	}
	own := request.Recovery.Binding.PreAuthTransaction
	useCommand, usePlan, err := useRepository(true).PrepareEvidenceUse(spec(suppressedOp, "", own), request, use)
	if err != nil || usePlan.Subject != "" || useRepository(true).ValidateRiskEvidenceCommand(useCommand, usePlan) != nil {
		t.Fatal("suppressed request could not consume its own subjectless evidence", err)
	}
	if useRepository(false).ValidateRiskEvidenceCommand(useCommand, usePlan) == nil {
		t.Fatal("suppressed use validated without the opt-in")
	}
	for name, candidate := range map[string]identity.FeatureCommandSpec{
		"another flow": spec(suppressedOp, "", "another-preauth-flow"),
		"user-bound":   spec(nativeOp, "subject", ""),
	} {
		if _, _, err := useRepository(true).PrepareEvidenceUse(candidate, request, use); err == nil {
			t.Fatal(name, "consumed subjectless evidence")
		}
	}
	if _, _, err := useRepository(false).PrepareEvidenceUse(spec(suppressedOp, "", own), request, use); err == nil {
		t.Fatal("suppressed use prepared without the opt-in")
	}
	// Reservation, which runs before any command validation, also requires
	// the opt-in; release and recovery restore historical custody without it.
	reservation := identitypostgres.RiskReservationBinding{Command: spec(suppressedOp, "", own).Binding, Plan: usePlan}
	if _, err := useRepository(true).restoreUse(reservation); err != nil {
		t.Fatal("suppressed reservation refused with the opt-in", err)
	}
	if _, err := useRepository(false).restoreUse(reservation); err == nil {
		t.Fatal("suppressed reservation restored without the opt-in")
	}
	if _, err := useRepository(false).restoreHistoricalUse(reservation); err != nil {
		t.Fatal("historical suppressed custody refused", err)
	}

	// Completion evidence can never be subjectless in storage.
	_, err = db.ExecContext(ctx, `INSERT INTO risk_store.issued_evidence SELECT tenant_id,decode(repeat('7f',16),'hex'),command_purpose,'rei1_1_'||repeat('A',43),'','phone-password-reset-complete',policy_version,key_version,binding_digest,intent_digest,proof_digest,decode(repeat('7e',32),'hex'),issued_at,expires_at,state,response_envelope FROM risk_store.issued_evidence LIMIT 1`)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.ConstraintName != "risk_issued_suppressed_initiation" {
		t.Fatal("subjectless completion evidence was stored", err)
	}
}
