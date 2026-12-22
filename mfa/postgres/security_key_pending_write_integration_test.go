//go:build integration

package mfapostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
	"github.com/jackc/pgx/v5"
)

type securityKeyAllowCeremony struct{}

func (securityKeyAllowCeremony) Decide(_ context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	return authorization.Decision{Outcome: authorization.Allow, Revision: c.PolicyRevision}, nil
}

// securityKeyPrimaryFixture is a labeled test implementation of the consumer
// port, not a verifier. The genuine published password source is proven in
// password/postgres; here a one-use probe row makes the original proof
// consumption observable so rollback and replay of the same Work are checked.
type securityKeyPrimaryFixture struct {
	deadline  time.Time
	denyFinal bool
}

func (p *securityKeyPrimaryFixture) Command(b identity.CommandBinding, fields []identity.FeatureField) (identity.Command, error) {
	return identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: securityKeyEnrollmentOperation(), Fields: fields})
}
func (p *securityKeyPrimaryFixture) Consume(ctx context.Context, w kernel.Work, _ kernel.FeatureExecutionContributor, c identity.Command) error {
	spec, _ := c.Feature()
	n, err := w.Exec(ctx, `INSERT INTO security_key_primary_probe(command_id) VALUES($1)`, string(spec.Binding.CommandID))
	if err != nil || n != 1 {
		return identity.ConflictError{}
	}
	return nil
}
func (p *securityKeyPrimaryFixture) Check(ctx context.Context, _ kernel.Work, _ kernel.FeatureExecutionContributor, _ identity.Command) error {
	if p.denyFinal {
		return identity.ForbiddenError{}
	}
	return ctx.Err()
}
func (p *securityKeyPrimaryFixture) Deadline() (time.Time, error) { return p.deadline, nil }
func (p *securityKeyPrimaryFixture) Snapshot() ([]byte, error)    { return []byte("fixture"), nil }
func (p *securityKeyPrimaryFixture) Original() (session.Session, error) {
	return session.Session{}, identity.ForbiddenError{}
}
func (p *securityKeyPrimaryFixture) Recover(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, identity.ForbiddenError{}
}

// securityKeyEnrollmentOwner is the registered MFA feature contributor that
// delegates its whole Apply/final Check to the writer under test.
type securityKeyEnrollmentOwner struct {
	write      *SecurityKeyEnrollmentWrite
	command    identity.Command
	applied    int
	afterApply func()
}

func (*securityKeyEnrollmentOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyEnrollmentOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyEnrollmentOperation()}
}
func (p *securityKeyEnrollmentOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	return p.write.Validate(c, plan)
}
func (p *securityKeyEnrollmentOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.write.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied++
	if p.afterApply != nil {
		p.afterApply()
	}
	return identity.FeatureReceipt{Operation: securityKeyEnrollmentOperation(), BeforeVersion: 0, AfterVersion: 1}, nil
}
func (p *securityKeyEnrollmentOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.write.Check(ctx, w, p, c)
}
func (p *securityKeyEnrollmentOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.write.Recover(ctx, w, p)
}

// securityKeyEnrollmentParent is the WebAuthn store adapter that runs each
// registration-options creation through the native MFA pending writer.
type securityKeyEnrollmentParent struct {
	*webauthnpg.Store
	pool      *database.Pool
	config    kernel.CoordinatorConfig
	primary   *securityKeyPrimaryFixture
	authority uint64
	profiles  FactorProfiles
	created   func(now time.Time) time.Time
	ttl       time.Duration
	// afterGenerate and afterApply let a case move the database clock past
	// the pending deadline between the protected phases.
	afterGenerate, afterApply func()
	mu                        sync.Mutex
	retained                  map[identity.CommandID]SecurityKeyEnrollmentPreparation
	results                   map[identity.CommandID]securityKeyEnrollmentRun
	last                      *securityKeyEnrollmentOwner
	lastErr                   error
}

// securityKeyEnrollmentRun is one native execution's coordinator result,
// native error and protocol Result error, keyed by the creation command.
type securityKeyEnrollmentRun struct {
	owner             *securityKeyEnrollmentOwner
	result            identity.CommandResult
	native, resultErr error
}

func (s *securityKeyEnrollmentParent) coordinator(owner *securityKeyEnrollmentOwner) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
	directory, err := kernel.NewRepository(s.pool, kernel.Config{MaximumDuration: 5 * time.Second})
	if err != nil {
		return nil, nil, err
	}
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		return nil, nil, err
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		return nil, nil, err
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, auditing, lifecycle, owner})
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.config)
	return coordinator, registry, err
}

func (s *securityKeyEnrollmentParent) CreateCeremony(ctx context.Context, input webauthn.CeremonyCreation) (webauthn.CeremonyRecord, webauthn.Challenge, identity.CommitOutcome, error) {
	intent, err := input.Intent()
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	var now time.Time
	if err := s.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	// A retry of the same creation command reuses its original retained
	// preparation (factor and instants); it is never renewed.
	s.mu.Lock()
	preparation, retained := s.retained[intent.Context.CommandID]
	if !retained {
		factorID, err := identity.NewCommandID()
		if err != nil {
			s.mu.Unlock()
			return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
		}
		preparation = SecurityKeyEnrollmentPreparation{FactorID: string(factorID), AuthorityVersion: s.authority,
			CreatedAt: s.created(now.UTC().Truncate(time.Microsecond)), TTL: s.ttl}
		s.retained[intent.Context.CommandID] = preparation
	}
	s.mu.Unlock()
	pending, err := NewPreparedSecurityKeyEnrollment(input, preparation)
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	write, err := NewSecurityKeyEnrollmentWrite(pending, s.Store, s.primary, s.profiles)
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	defer write.Discard()
	owner := &securityKeyEnrollmentOwner{write: write, afterApply: s.afterApply}
	result, runErr := s.execute(ctx, owner, now)
	record, challenge, err := write.Result(result)
	s.mu.Lock()
	s.last, s.lastErr = owner, runErr
	s.results[intent.Context.CommandID] = securityKeyEnrollmentRun{owner: owner, result: result, native: runErr, resultErr: err}
	s.mu.Unlock()
	if runErr != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, result.Outcome, runErr
	}
	return record, challenge, result.Outcome, err
}

func (s *securityKeyEnrollmentParent) execute(ctx context.Context, owner *securityKeyEnrollmentOwner, now time.Time) (identity.CommandResult, error) {
	m, err := owner.write.pending.Metadata()
	if err != nil {
		return identity.CommandResult{}, err
	}
	op := securityKeyEnrollmentOperation()
	b := identity.CommandBinding{CommandID: m.CreationCommandID, TenantID: m.TenantID, UserID: m.UserID, ActorID: identity.ActorID(m.UserID), ActorKind: authorization.SubjectUser,
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "security-key-enrollment", PolicyVersion: 1, CorrelationID: "security-key-enrollment", RecordID: m.FactorID}
	fields, err := owner.write.Fields()
	if err != nil {
		return identity.CommandResult{}, err
	}
	command, err := s.primary.Command(b, fields)
	if err != nil {
		return identity.CommandResult{}, err
	}
	owner.command = command
	coordinator, registry, err := s.coordinator(owner)
	if err != nil {
		return identity.CommandResult{}, err
	}
	life := kernel.LifecyclePlan{EventType: "factor.enrollment-created.v1", BeforeVersion: 0, AfterVersion: 1}
	builder, _ := audit.NewBuilder(audit.BuilderConfig{})
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "factor", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "factor", "aggregate.id": b.RecordID,
			"aggregate.before_version": strconv.FormatUint(life.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(life.AfterVersion, 10), "retention.class": "protected"}})
	if err != nil {
		return identity.CommandResult{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "factor", seed)
	if err != nil {
		return identity.CommandResult{}, err
	}
	declaration := kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "factor", Feature: &kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, Lifecycle: &life,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}
	plan, err := coordinator.PrepareCommandPlan(b, command, declaration)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return s.run(ctx, coordinator, owner, b, command, plan, now)
}

func (s *securityKeyEnrollmentParent) run(ctx context.Context, coordinator *kernel.Coordinator, owner *securityKeyEnrollmentOwner, b identity.CommandBinding, command identity.Command, plan kernel.CommandPlan, now time.Time) (identity.CommandResult, error) {
	reservation, result, err := coordinator.ReserveCommand(ctx, b, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		return result, err
	}
	if err := owner.write.Generate(ctx, now); err != nil {
		return identity.CommandResult{}, err
	}
	if s.afterGenerate != nil {
		s.afterGenerate()
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{Binding: b, Outcome: identity.CommitOutcomeUnknown}, err
	}
	defer coordinator.Abort(w, identity.UnavailableError{})
	provisional, err := coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		return coordinator.Abort(w, err)
	}
	return coordinator.Commit(w, provisional)
}

type securityKeyEnrollmentFixture struct {
	ctx     context.Context
	pool    *database.Pool
	parent  *securityKeyEnrollmentParent
	service webauthn.Service
}

func newSecurityKeyEnrollmentFixture(t *testing.T) *securityKeyEnrollmentFixture {
	t.Helper()
	// go-audit migrations create cluster-wide roles. Registered before the
	// database cleanup, this runs after the owned database is dropped.
	t.Cleanup(func() {
		ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		admin, err := pgx.Connect(ctx, os.Getenv("IDENTITY_MFA_TEST_DSN"))
		if err != nil {
			t.Error("owned role cleanup", err)
			return
		}
		defer func() { _ = admin.Close(context.Background()) }()
		if _, err := admin.Exec(ctx, `DROP ROLE IF EXISTS audit_reader, audit_retention, audit_writer`); err != nil {
			t.Error("owned role cleanup", err)
		}
	})
	ctx, pool, _ := newOAuthSigninFactorStore(t)
	native := RecoveryMigrationSource{Base: TOTPFactorMigrationSource{Base: ContinuationMigrationSource{Base: MigrationSource{Version: 1}, Version: 2}, Version: 3}, Version: 4}
	mfaHistory, err := (SecurityKeyEnrollmentMigrationSource{Base: OTPFactorMigrationSource{Base: FactorReferenceMigrationSource{Base: native, Version: 5}, Version: 6}, Version: 7}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range mfaHistory {
		if step.Version() > 1 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("native MFA history", step.Name(), err)
			}
		}
	}
	protocol, err := (webauthnpg.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := (webauthnpg.SecurityKeyMigrationSource{Version: 7}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(protocol, selected[0]) {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("native WebAuthn history", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, auditpg.FreshInstallPreflightSQL()); err != nil {
		t.Fatal(err)
	}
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
				t.Fatal("native effect migration", err)
			}
		}
	}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE security_key_primary_probe(command_id text PRIMARY KEY);
INSERT INTO identity_mfa.factor_authorities VALUES('tenant-a','user-a',1,0,decode(repeat('01',16),'hex'),'identity.password.signup')`); err != nil {
		t.Fatal(err)
	}
	config := kernel.CoordinatorConfig{MaximumDuration: 5 * time.Second, LeaseDuration: 30 * time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}},
		QueryPolicy: &kernel.CommandQueryPolicy{Clock: clock.System{}, Authorization: securityKeyAllowCeremony{}, PolicyVersion: 1}}
	store, err := webauthnpg.New(pool, webauthnpg.Config{Coordinator: config, PolicyID: "webauthn-test", PolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	f := &securityKeyEnrollmentFixture{ctx: ctx, pool: pool}
	f.parent = &securityKeyEnrollmentParent{Store: store, pool: pool, config: config, authority: 1, ttl: 5 * time.Minute, profiles: FactorProfiles{OTP: true},
		created: func(now time.Time) time.Time { return now }, primary: &securityKeyPrimaryFixture{deadline: time.Now().Add(time.Minute)},
		retained: map[identity.CommandID]SecurityKeyEnrollmentPreparation{}, results: map[identity.CommandID]securityKeyEnrollmentRun{}}
	key, err := webauthn.NewChallengeDigestKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	f.service, err = webauthn.New(webauthn.Config{TenantID: "tenant-a",
		RelyingParty: webauthn.RelyingParty{ID: "example.com", Name: "Security keys", Origins: []string{"https://login.example.com"}, Version: 1},
		ChallengeKey: key, MaximumDuration: 5 * time.Second}, webauthn.Dependencies{Store: f.parent})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *securityKeyEnrollmentFixture) begin(t *testing.T) (webauthn.RegistrationOptions, error) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return f.beginCommand(id)
}

func (f *securityKeyEnrollmentFixture) beginCommand(id identity.CommandID) (webauthn.RegistrationOptions, error) {
	return f.service.BeginRegistration(f.ctx, webauthn.BeginRegistrationRequest{
		Context:    webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "user-a", CorrelationID: "security-key-enrollment"},
		UserHandle: bytes.Repeat([]byte{4}, 32), Origin: "https://login.example.com"})
}

type securityKeyEnrollmentCounts struct {
	pending, ceremonies, probes, active int
	authority                           string
}

func (f *securityKeyEnrollmentFixture) counts(t *testing.T) securityKeyEnrollmentCounts {
	t.Helper()
	var c securityKeyEnrollmentCounts
	err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_enrollments),(SELECT count(*) FROM webauthn.ceremonies),(SELECT count(*) FROM security_key_primary_probe),active_factors,version::text FROM identity_mfa.factor_authorities WHERE tenant_id='tenant-a' AND user_id='user-a'`).
		Scan(&c.pending, &c.ceremonies, &c.probes, &c.active, &c.authority)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Native pending security-key enrollment: genuine root registration options
// through the real WebAuthn native creation participant, the registered MFA
// pending writer and the actual coordinator on PostgreSQL. The original
// password primary is a labeled test port; its genuine implementation is
// proven by password/postgres. No factor is activated by this operation.
func TestSecurityKeyPendingEnrollmentPostgres(t *testing.T) {
	t.Run("commit-and-replay", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		options, err := f.service.BeginRegistration(f.ctx, webauthn.BeginRegistrationRequest{})
		if err == nil {
			t.Fatal("zero registration request admitted", options)
		}
		options, err = f.begin(t)
		if err != nil {
			t.Fatalf("genuine pending enrollment denied: %v (native %v)", err, f.parent.lastErr)
		}
		ceremony, ok := options.Ceremony()
		if !ok || ceremony.ID == "" {
			t.Fatal("committed enrollment returned no ceremony")
		}
		if got := f.counts(t); got != (securityKeyEnrollmentCounts{pending: 1, ceremonies: 1, probes: 1, active: 0, authority: "2"}) {
			t.Fatalf("pending enrollment did not commit exactly once: %+v", got)
		}
		m, _ := f.parent.last.write.pending.Metadata()
		var user, factor, rp, origin, epoch string
		var handle, command []byte
		var created, expires time.Time
		err = f.pool.Raw().QueryRow(f.ctx, `SELECT user_id,factor_id,rp_id,origin,authority_version::text,user_handle,created_command_id,created_at,expires_at FROM identity_mfa.security_key_enrollments`).
			Scan(&user, &factor, &rp, &origin, &epoch, &handle, &command, &created, &expires)
		if err != nil {
			t.Fatal(err)
		}
		wantCommand, _ := base64.RawURLEncoding.DecodeString(string(m.CreationCommandID))
		if user != "user-a" || factor != m.FactorID || rp != "example.com" || origin != "https://login.example.com" || epoch != "1" || !bytes.Equal(handle, m.UserHandle) ||
			!bytes.Equal(command, wantCommand) || !created.Equal(m.CreatedAt) || !expires.Equal(m.ExpiresAt) {
			t.Fatal("pending metadata not persisted exactly", user, factor, rp, origin, epoch)
		}
		if string(m.CreationCommandID) != ceremony.ID {
			t.Fatal("pending factor not bound to the original protocol ceremony")
		}
		original := f.parent.results[m.CreationCommandID]
		if original.native != nil || original.resultErr != nil || original.result.Outcome != identity.CommitOutcomeCommitted || original.owner.applied != 1 {
			t.Fatal("original enrollment result is not the committed one", original.result.Outcome, original.native, original.resultErr)
		}
		// Exact retry through the root service with the same creation command
		// and the retained original preparation.
		retry, err := f.beginCommand(m.CreationCommandID)
		var replayed webauthn.Replay
		if !errors.As(err, &replayed) || replayed.CommandID != m.CreationCommandID {
			t.Fatalf("exact retry was not an original-command replay: %T %v", err, err)
		}
		if _, ok := retry.Ceremony(); ok {
			t.Fatal("exact retry returned fresh options")
		}
		again := f.parent.results[m.CreationCommandID]
		if again.owner == original.owner || again.native != nil || again.result.Outcome != identity.CommitOutcomeCommitted || again.result.Binding != original.result.Binding || again.owner.applied != 0 {
			t.Fatal("exact retry did not return the original committed binding without Apply", again.result.Outcome, again.native, again.owner.applied)
		}
		if retried, _ := again.owner.write.pending.Metadata(); retried.FactorID != m.FactorID || !retried.CreatedAt.Equal(m.CreatedAt) || !retried.ExpiresAt.Equal(m.ExpiresAt) {
			t.Fatal("exact retry renewed the retained preparation")
		}
		if got := f.counts(t); got != (securityKeyEnrollmentCounts{pending: 1, ceremonies: 1, probes: 1, active: 0, authority: "2"}) {
			t.Fatalf("exact replay repeated effects: %+v", got)
		}
	})

	// Deadline fences inside the transaction: the pending intent expires after
	// generation but before protected Apply, or after Apply but before the
	// registered final Check. Either must roll everything back.
	for _, c := range []struct {
		name  string
		setup func(*securityKeyEnrollmentFixture, func())
	}{
		{"expires-before-apply", func(f *securityKeyEnrollmentFixture, wait func()) { f.parent.afterGenerate = wait }},
		{"expires-before-final-check", func(f *securityKeyEnrollmentFixture, wait func()) { f.parent.afterApply = wait }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSecurityKeyEnrollmentFixture(t)
			f.parent.ttl = time.Second
			var deadline time.Time
			f.parent.created = func(now time.Time) time.Time { deadline = now.Add(time.Second); return now }
			c.setup(f, func() { time.Sleep(time.Until(deadline) + 200*time.Millisecond) })
			if _, err := f.begin(t); err == nil {
				t.Fatal("expired pending intent committed")
			}
			var forbidden identity.ForbiddenError
			if !errors.As(f.parent.lastErr, &forbidden) {
				t.Fatalf("expiry was not refused by the in-transaction fence: %T %v", f.parent.lastErr, f.parent.lastErr)
			}
			if f.parent.last.applied != map[string]int{"expires-before-apply": 0, "expires-before-final-check": 1}[c.name] {
				t.Fatal("expiry refused at the wrong phase", f.parent.last.applied)
			}
			if got := f.counts(t); got != (securityKeyEnrollmentCounts{authority: "1"}) {
				t.Fatalf("expired enrollment left effects: %+v", got)
			}
		})
	}

	t.Run("concurrent-same-authority", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		ids := make([]identity.CommandID, 2)
		for i := range ids {
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			ids[i] = id
		}
		errs := make([]error, 2)
		var wg sync.WaitGroup
		for i := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = f.beginCommand(ids[i])
			}()
		}
		wg.Wait()
		committed := 0
		for i, err := range errs {
			if err == nil {
				committed++
				continue
			}
			native := f.parent.results[ids[i]].native
			var forbidden identity.ForbiddenError
			var conflict identity.ConflictError
			if !errors.As(native, &forbidden) && !errors.As(native, &conflict) {
				t.Fatalf("losing enrollment failed for another reason: %T %v (service %v)", native, native, err)
			}
		}
		if committed != 1 {
			t.Fatal("concurrent enrollments on one authority version did not commit exactly once", errs)
		}
		if got := f.counts(t); got != (securityKeyEnrollmentCounts{pending: 1, ceremonies: 1, probes: 1, active: 0, authority: "2"}) {
			t.Fatalf("concurrent enrollment effects: %+v", got)
		}
	})

	nothing := securityKeyEnrollmentCounts{authority: "1"}
	for _, c := range []struct {
		name  string
		setup func(*securityKeyEnrollmentFixture)
		want  securityKeyEnrollmentCounts
	}{
		{"final-check-denial", func(f *securityKeyEnrollmentFixture) { f.parent.primary.denyFinal = true }, nothing},
		{"stale-factor-authority", func(f *securityKeyEnrollmentFixture) { f.parent.authority = 2 }, nothing},
		{"active-factor", func(f *securityKeyEnrollmentFixture) {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=1`); err != nil {
				panic(err)
			}
		}, securityKeyEnrollmentCounts{active: 1, authority: "1"}},
		{"expired-intent", func(f *securityKeyEnrollmentFixture) {
			f.parent.ttl = time.Second
			f.parent.created = func(now time.Time) time.Time { return now.Add(-2 * time.Second) }
		}, nothing},
		{"expired-primary", func(f *securityKeyEnrollmentFixture) { f.parent.primary.deadline = time.Now().Add(-time.Second) }, nothing},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSecurityKeyEnrollmentFixture(t)
			c.setup(f)
			if options, err := f.begin(t); err == nil {
				if _, ok := options.Ceremony(); ok {
					t.Fatal("denied enrollment returned options")
				}
				t.Fatal("denied enrollment succeeded")
			}
			if got := f.counts(t); got != c.want {
				t.Fatalf("denied enrollment left effects: %+v want %+v (native %v)", got, c.want, f.parent.lastErr)
			}
		})
	}

	t.Run("live-pending-budget", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		for i := 1; i <= 8; i++ {
			f.parent.authority = uint64(i)
			if _, err := f.begin(t); err != nil {
				t.Fatalf("pending enrollment %d denied: %v (native %v)", i, err, f.parent.lastErr)
			}
		}
		f.parent.authority = 9
		_, err := f.begin(t)
		var forbidden identity.ForbiddenError
		if !errors.As(err, &forbidden) && !errors.As(f.parent.lastErr, &forbidden) {
			t.Fatal("ninth live pending enrollment was not forbidden", err, f.parent.lastErr)
		}
		if got := f.counts(t); got != (securityKeyEnrollmentCounts{pending: 8, ceremonies: 8, probes: 8, active: 0, authority: "9"}) {
			t.Fatalf("budget denial left effects: %+v", got)
		}
	})
}

// With security keys selected, a live pending security key registers in the
// shared factor-reference namespace, counts toward the shared live pending
// budget the TOTP and OTP owners enforce, and denies the email-OTP reset fence
// like a pending TOTP or OTP factor. Unselected owners never read its storage.
func TestSecurityKeyFactorProfilesPostgres(t *testing.T) {
	f := newSecurityKeyEnrollmentFixture(t)
	if _, err := f.begin(t); err != nil {
		t.Fatalf("pending enrollment denied: %v (native %v)", err, f.parent.lastErr)
	}
	m, _ := f.parent.last.write.pending.Metadata()
	var method string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT method FROM identity_mfa.factor_references WHERE tenant_id='tenant-a' AND user_id='user-a' AND factor_id=$1`, m.FactorID).Scan(&method); err != nil || method != "security-key" {
		t.Fatal("pending security key not registered as a factor reference", method, err)
	}
	selected := FactorProfiles{OTP: true, SecurityKeys: true}
	count := func(p FactorProfiles) int64 {
		var n int64
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT `+p.livePendingCountSQL("clock_timestamp()"), "tenant-a", "user-a").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count(FactorProfiles{OTP: true}) != 0 || count(selected) != 1 {
		t.Fatal("selected budget does not count the live pending security key", count(FactorProfiles{OTP: true}), count(selected))
	}
	for i := 2; i <= 8; i++ {
		f.parent.authority = uint64(i)
		if _, err := f.begin(t); err != nil {
			t.Fatalf("pending enrollment %d denied: %v", i, err)
		}
	}
	if got := count(selected); got != 8 {
		t.Fatal("eight live pending security keys did not exhaust the shared budget", got)
	}
	for _, c := range []struct {
		name     string
		profiles FactorProfiles
		allowed  bool
	}{{"unselected", FactorProfiles{}, true}, {"selected", selected, false}} {
		t.Run("email-otp-reset/"+c.name, func(t *testing.T) {
			coordinator, w, _ := emailOTPResetReaderWork(t, f.ctx, f.pool)
			defer func() { _, _ = coordinator.Abort(w, identity.ForbiddenError{}) }()
			binding, err := w.Scope()
			if err != nil {
				t.Fatal(err)
			}
			_, err = requireEmailOTPResetFactors(f.ctx, w, binding, "user-a", 0, c.profiles)
			if c.allowed && err != nil {
				t.Fatal("unselected reset fence read security-key storage or denied", err)
			}
			if !c.allowed && !errors.Is(err, identity.ForbiddenError{}) {
				t.Fatal("pending security key did not deny the selected email-OTP reset", err)
			}
		})
	}
}

// Sibling fences for pending security keys: the admin MFA reset authority read
// sees the security-key factor reference as an unsupported method, so the
// all-target reset fails closed, and the all-target disable statement removes
// the pending enrollments while their immutable factor references remain. This
// exercises the exact SQL the owners run, not the full disable or reset
// services.
func TestSecurityKeyPendingSiblingFencesPostgres(t *testing.T) {
	f := newSecurityKeyEnrollmentFixture(t)
	for i := 1; i <= 2; i++ {
		f.parent.authority = uint64(i)
		if _, err := f.begin(t); err != nil {
			t.Fatalf("pending enrollment %d denied: %v (native %v)", i, err, f.parent.lastErr)
		}
	}
	var version string
	var active int32
	var unsupported bool
	if err := f.pool.Raw().QueryRow(f.ctx, adminMFAResetEffectAuthoritySQL, "tenant-a", "user-a").Scan(&version, &active, &unsupported); err != nil || !unsupported {
		t.Fatal("admin reset did not see the pending security-key reference", unsupported, err)
	}
	n, err := f.pool.Raw().Exec(f.ctx, securityKeyDisablePendingSQL, "tenant-a", "user-a")
	if err != nil || n.RowsAffected() != 2 {
		t.Fatal("all-target disable did not remove both pending enrollments", err)
	}
	var pending, references int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity_mfa.security_key_enrollments),(SELECT count(*) FROM identity_mfa.factor_references WHERE method='security-key')`).Scan(&pending, &references); err != nil || pending != 0 || references != 2 {
		t.Fatal("disable left pending keys or dropped factor references", pending, references, err)
	}
}
