//go:build integration

package mfapostgres

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	auth "github.com/faustbrian/go-authentication/v3"
	"github.com/faustbrian/go-authorization/v3"
	capabilitypg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	webauthn "github.com/faustbrian/go-webauthn"
	webauthnpg "github.com/faustbrian/go-webauthn/postgres"
)

// securityKeyCompletionSelection is one seeded original continuation and its
// MFA completion child for the second-factor sign-in path.
type securityKeyCompletionSelection struct {
	scope      webauthnpg.SecurityKeyContinuationScope
	child      kernel.CapabilityPlan
	plan       kernel.MFACompletionPlan
	factorID   string
	primary    identity.CommandID
	denyCheck  bool
	mu         sync.Mutex
	last       *securityKeyCompletionOwner
	lastResult identity.CommandResult
	lastErr    error
	optionsErr error
}

// LoadCredential selects the confirmed security-key protocol credential.
func (s *securityKeyEnrollmentParent) LoadCredential(ctx context.Context, q webauthn.Lookup, id []byte) (webauthn.Credential, error) {
	return s.Store.LoadSecurityKeyCredential(ctx, q, id)
}

// securityKeyAssertOptionsOwner registers identified assertion options under
// the anonymous original MFA flow.
type securityKeyAssertOptionsOwner struct {
	creation *webauthnpg.SecurityKeyCreation
	store    *webauthnpg.Store
	command  identity.Command
	plan     kernel.MFACompletionPlan
}

func (*securityKeyAssertOptionsOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyAssertOptionsOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyAnonymousOperation("security-key-assert-options")}
}
func (p *securityKeyAssertOptionsOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	return p.creation.Validate(c, plan)
}
func (p *securityKeyAssertOptionsOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := SpendSecurityKeyOptionsAttempt(ctx, w, p, c, p.plan); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := p.creation.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return identity.FeatureReceipt{Operation: securityKeyAnonymousOperation("security-key-assert-options")}, nil
}
func (p *securityKeyAssertOptionsOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	return p.creation.Check(ctx, w, p, c)
}
func (p *securityKeyAssertOptionsOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.store.RecoverSecurityKey(ctx, w, p)
}

func securityKeyAnonymousOperation(name string) identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa." + name, SchemaID: "mfa-" + name, SchemaVersion: 1, RecordRequirement: identity.FeatureRecordOmitted, SubjectRequirement: identity.FeatureSubjectAnonymousFlow}
}

// securityKeyCompletionOwner is the registered MFA completion contributor: it
// locks the native continuation and confirmed factor, applies the WebAuthn
// assertion participant and records the completion in one Work. The original
// primary admission marker is a labeled preparation fixture, not a verifier.
type securityKeyCompletionOwner struct {
	finalization *webauthnpg.SecurityKeyFinalization
	store        *webauthnpg.Store
	sel          *securityKeyCompletionSelection
	credential   []byte
	input        webauthn.AssertionTransition
	command      identity.Command
	plan         kernel.CommandPlan
	locked       LockedSecurityKeyCompletion
	entered      bool
	applied      bool
	applyError   error
	recorded     SecurityKeyCompletionFactor
}

func (*securityKeyCompletionOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyCompletionOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyAnonymousOperation("security-key-assert-verify")}
}
func (p *securityKeyCompletionOwner) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	return p.finalization.Validate(c, plan)
}
func (p *securityKeyCompletionOwner) ValidateMFACompletion(c identity.Command, child kernel.CapabilityPlan, completion kernel.MFACompletionPlan) error {
	if c != p.command || child != p.sel.child || completion != p.sel.plan {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *securityKeyCompletionOwner) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	p.entered = true
	receipt, err := p.apply(ctx, w, c)
	p.applyError = err
	return receipt, err
}
func (p *securityKeyCompletionOwner) apply(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	locked, err := LockSecurityKeyCompletion(ctx, w, p, c, p.sel.factorID, p.input, p.store)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.locked = locked
	if _, _, _, err := RequireRecordedSecurityKeyCompletion(ctx, w, p, c, locked); err == nil {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	if err := p.finalization.Apply(ctx, w, p, c); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if err := RecordSecurityKeyCompletion(ctx, w, p, c, locked); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if RecordSecurityKeyCompletion(ctx, w, p, c, locked) == nil {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	scope, factor, primary, err := RequireRecordedSecurityKeyCompletion(ctx, w, p, c, locked)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if primary != p.sel.primary || scope.ID != mfa.ContinuationID(p.sel.plan.ID) || factor.FactorID != p.sel.factorID || !bytes.Equal(factor.CredentialID, p.credential) {
		return identity.FeatureReceipt{}, identity.ForbiddenError{}
	}
	p.recorded, p.applied = factor, true
	return identity.FeatureReceipt{Operation: securityKeyAnonymousOperation("security-key-assert-verify")}, nil
}
func (p *securityKeyCompletionOwner) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	if err := p.finalization.Check(ctx, w, p, c); err != nil {
		return err
	}
	if p.sel.denyCheck {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *securityKeyCompletionOwner) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return p.store.RecoverSecurityKey(ctx, w, p)
}
func (p *securityKeyCompletionOwner) AdmitFeaturePreparation(ctx context.Context, w kernel.Work, c identity.Command) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	_, _, _, err := w.FeatureScope(p)
	return err
}
func (p *securityKeyCompletionOwner) ValidateFeaturePreparation(c identity.Command, plan kernel.CommandPlan) error {
	return p.ValidateFeatureCommand(c, plan)
}
func (p *securityKeyCompletionOwner) GenerateFeaturePreparation(ctx context.Context, c identity.Command, generation uint64) ([]byte, error) {
	if c != p.command || generation == 0 || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	return []byte("security-key-primary-admission-fixture"), nil
}
func (p *securityKeyCompletionOwner) RestoreFeaturePreparation(ctx context.Context, c identity.Command, generation uint64, wire []byte) (identity.Command, kernel.CommandPlan, error) {
	if c != p.command || generation == 0 || string(wire) != "security-key-primary-admission-fixture" || ctx.Err() != nil {
		return identity.Command{}, kernel.CommandPlan{}, identity.ForbiddenError{}
	}
	return c, p.plan, nil
}

type securityKeyCompletionAdmission struct{ owner *securityKeyCompletionOwner }

func (a securityKeyCompletionAdmission) Check(ctx context.Context) error { return ctx.Err() }
func (a securityKeyCompletionAdmission) Generate(ctx context.Context, generation uint64) ([]byte, error) {
	return a.owner.GenerateFeaturePreparation(ctx, a.owner.command, generation)
}
func (p *securityKeyCompletionOwner) PrepareFeatureAdmission(ctx context.Context, c identity.Command) (kernel.FeaturePreparationAdmission, error) {
	if c != p.command || ctx.Err() != nil {
		return nil, identity.ForbiddenError{}
	}
	return securityKeyCompletionAdmission{p}, nil
}
func (p *securityKeyCompletionOwner) RestoreFeatureAdmission(ctx context.Context, c identity.Command, generation uint64, wire []byte) (kernel.FeaturePreparationAdmission, error) {
	if _, _, err := p.RestoreFeaturePreparation(ctx, c, generation, wire); err != nil {
		return nil, err
	}
	return securityKeyCompletionAdmission{p}, nil
}

func (s *securityKeyEnrollmentParent) coordinatorWith(owner kernel.Contributor, extra ...kernel.Contributor) (*kernel.Coordinator, *kernel.ContributorRegistry, error) {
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
	registry, err := kernel.NewContributorRegistry(append([]kernel.Contributor{directory, auditing, lifecycle, owner}, extra...))
	if err != nil {
		return nil, nil, err
	}
	coordinator, err := kernel.NewCoordinator(s.pool, registry, s.config)
	return coordinator, registry, err
}

// anonymousDeclaration builds the audit and lifecycle declaration for one
// anonymous original-flow MFA command.
func (s *securityKeyEnrollmentParent) anonymousDeclaration(owner kernel.FeatureExecutionContributor, b identity.CommandBinding, op identity.FeatureOperation, life kernel.LifecyclePlan, subjectType string, child bool) (*kernel.Coordinator, kernel.CommandPlan, error) {
	var extra []kernel.Contributor
	if child {
		extra = append(extra, capabilitypg.NewParticipant())
	}
	coordinator, registry, err := s.coordinatorWith(owner, extra...)
	if err != nil {
		return nil, kernel.CommandPlan{}, err
	}
	builder, _ := audit.NewBuilder(audit.BuilderConfig{})
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorService, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: subjectType, ID: b.AnonymousFlowID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": subjectType, "aggregate.id": b.AnonymousFlowID,
			"aggregate.before_version": "0", "aggregate.after_version": "0", "retention.class": "protected"}})
	if err != nil {
		return nil, kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, subjectType, seed)
	if err != nil {
		return nil, kernel.CommandPlan{}, err
	}
	return coordinator, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: subjectType, Feature: &kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, Lifecycle: &life,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}}, nil
}

func (s *securityKeyEnrollmentParent) anonymousBinding(c webauthn.CeremonyContext, op identity.FeatureOperation) identity.CommandBinding {
	return identity.CommandBinding{CommandID: c.CommandID, TenantID: c.TenantID, ActorID: c.ActorID, ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: string(s.completion.scope.PreAuthID),
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "security-key-signin", PolicyVersion: 1, CorrelationID: c.CorrelationID}
}

func (s *securityKeyEnrollmentParent) createAssertionOptions(ctx context.Context, input webauthn.CeremonyCreation) (_ webauthn.CeremonyRecord, _ webauthn.Challenge, _ identity.CommitOutcome, failure error) {
	defer func() {
		if failure != nil {
			s.completion.mu.Lock()
			s.completion.optionsErr = errors.Join(s.completion.optionsErr, failure)
			s.completion.mu.Unlock()
		}
	}()
	intent, err := input.Intent()
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	creation, err := s.Store.SecurityKeyAssertionCreation(input, s.completion.scope)
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	defer creation.Discard()
	op := securityKeyAnonymousOperation("security-key-assert-options")
	fields, err := creation.Fields()
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	b := s.anonymousBinding(intent.Context, op)
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	s.completion.mu.Lock()
	plan := s.completion.plan
	s.completion.mu.Unlock()
	owner := &securityKeyAssertOptionsOwner{creation: creation, store: s.Store, command: command, plan: plan}
	coordinator, declared, err := s.anonymousDeclaration(owner, b, op, kernel.LifecyclePlan{EventType: "mfa.security-key.challenge-created.v1"}, "factor", false)
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	commandPlan, err := coordinator.PrepareCommandPlan(b, command, declared)
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, identity.CommitOutcomeInvalid, err
	}
	reservation, result, err := coordinator.ReserveCommand(ctx, b, command, commandPlan)
	if err == nil && reservation != (kernel.Reservation{}) {
		var now time.Time
		if err = s.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err == nil {
			err = creation.Generate(ctx, now)
		}
		if err == nil {
			var w kernel.Work
			w, err = coordinator.Begin(ctx, reservation)
			if err == nil {
				var provisional identity.CommandResult
				provisional, err = coordinator.ApplyFeature(ctx, w, command)
				if err != nil {
					result, err = coordinator.Abort(w, err)
				} else {
					result, err = coordinator.Commit(w, provisional)
				}
			}
		}
	}
	record, challenge, resultErr := creation.Result(result)
	if err == nil && result.Outcome == identity.CommitOutcomeCommitted {
		// The committed options spent one continuation attempt; the next
		// command must name the continuation's current version.
		s.completion.mu.Lock()
		s.completion.plan.ContinuationVersion++
		s.completion.mu.Unlock()
	}
	s.completion.mu.Lock()
	s.completion.optionsErr = errors.Join(err, resultErr)
	s.completion.mu.Unlock()
	if err != nil {
		return webauthn.CeremonyRecord{}, webauthn.Challenge{}, result.Outcome, err
	}
	return record, challenge, result.Outcome, resultErr
}

// FinalizeAssertion runs the verified assertion through the native MFA
// completion owner under the original continuation's child.
func (s *securityKeyEnrollmentParent) FinalizeAssertion(ctx context.Context, input webauthn.AssertionTransition) (webauthn.Credential, identity.CommitOutcome, error) {
	sel := s.completion
	participant, err := s.Store.SecurityKeyAssertionFinalization(input, sel.scope)
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	m, err := input.Mutation()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	op := securityKeyAnonymousOperation("security-key-assert-verify")
	fields, err := participant.Fields()
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	b := s.anonymousBinding(m.Context, op)
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields})
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	owner := &securityKeyCompletionOwner{finalization: participant, store: s.Store, sel: sel, credential: bytes.Clone(m.Before.ID), input: input, command: command}
	coordinator, declaration, err := s.anonymousDeclaration(owner, b, op, kernel.LifecyclePlan{EventType: "session.created.v1"}, "authentication_attempt", true)
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	child, completion := sel.child, sel.plan
	declaration.Capability, declaration.MFACompletion = &child, &completion
	owner.plan = declaration
	plan, err := coordinator.PrepareFeaturePreparationPlan(command, declaration)
	if err != nil {
		return webauthn.Credential{}, identity.CommitOutcomeInvalid, err
	}
	result, runErr := coordinator.ExecutePreparedFeature(ctx, command, plan)
	sel.mu.Lock()
	sel.last, sel.lastResult, sel.lastErr = owner, result, runErr
	sel.mu.Unlock()
	credential, err := participant.Result(result)
	if runErr != nil {
		return webauthn.Credential{}, result.Outcome, runErr
	}
	return credential, result.Outcome, err
}

// signin activates one security key for user-a, then seeds an original
// password partial-authentication continuation allowing it and its MFA child.
func (f *securityKeyEnrollmentFixture) signin(t *testing.T, signer *ecdsa.PrivateKey, keyID []byte, allowed []string) *securityKeyCompletionSelection {
	t.Helper()
	return f.signinFor(t, signer, keyID, allowed, 5*time.Minute)
}

func (f *securityKeyEnrollmentFixture) signinFor(t *testing.T, signer *ecdsa.PrivateKey, keyID []byte, allowed []string, ttl time.Duration) *securityKeyCompletionSelection {
	t.Helper()
	ceremonyID, challenge := f.enroll(t)
	f.parent.activation.AuthorityVersion = 2
	if _, _, err := f.verify(t, ceremonyID, securityKeyRegistrationResponse(t, signer, keyID, challenge, 1)); err != nil {
		t.Fatal("security-key activation denied", err)
	}
	factorID := f.parent.retained[identity.CommandID(ceremonyID)].FactorID
	for _, file := range []fs.FS{capabilitypg.Migrations()} {
		entries, err := fs.ReadDir(file, ".")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			wire, err := fs.ReadFile(file, entry.Name())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Raw().Exec(f.ctx, strings.Split(string(wire), "-- +migrations Down")[0]); err != nil {
				t.Fatal("capability participant history", err)
			}
		}
	}
	counter, err := (kernel.CounterPreparationMigrationSource{Base: kernel.AdmissionPreparationMigrationSource{Base: kernel.PreparationMigrationSource{Base: kernel.MigrationSource{}, Version: 100}, Version: 101}, Version: 102}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, counter[len(counter)-1].UpSQL()); err != nil {
		t.Fatal("counter preparation history", err)
	}
	continuationID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	origin, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	originRaw, _ := base64.RawURLEncoding.DecodeString(string(origin))
	// Clone the committed enrollment command's coordinator-written journal
	// shape under the original primary purpose; only identity and purpose
	// change, so the continuation's origin fences see a genuine committed row.
	template, _ := base64.RawURLEncoding.DecodeString(ceremonyID)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	for _, statement := range []string{
		`CREATE TEMP TABLE origin_claim ON COMMIT DROP AS SELECT * FROM identity.identity_command_id_claims WHERE tenant_id='tenant-a' AND command_id=$1`,
		`CREATE TEMP TABLE origin_command ON COMMIT DROP AS SELECT * FROM identity.commands WHERE tenant_id='tenant-a' AND command_id=$1`,
	} {
		if _, err := tx.Exec(f.ctx, statement, template); err != nil {
			t.Fatal("clone committed command journal", err)
		}
	}
	for _, statement := range []string{
		`UPDATE origin_claim SET command_id=$1,purpose='identity.magic-link.consume'`,
		`UPDATE origin_command SET command_id=$1,purpose='identity.magic-link.consume'`,
	} {
		if _, err := tx.Exec(f.ctx, statement, originRaw); err != nil {
			t.Fatal("seed original committed primary command", err)
		}
	}
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims SELECT * FROM origin_claim`,
		`INSERT INTO identity.commands SELECT * FROM origin_command`,
	} {
		if _, err := tx.Exec(f.ctx, statement); err != nil {
			t.Fatal("seed original committed primary command", err)
		}
	}
	var fingerprintWire []byte
	var generation string
	if err := tx.QueryRow(f.ctx, `SELECT k.fingerprint,j.generation::text FROM identity.identity_command_id_claims k JOIN identity.commands j USING(command_id,tenant_id,purpose) WHERE k.command_id=$1 AND j.state='committed'`, originRaw).Scan(&fingerprintWire, &generation); err != nil || len(fingerprintWire) != 32 {
		t.Fatal("cloned original command is not committed", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	var fingerprint [32]byte
	copy(fingerprint[:], fingerprintWire)
	var now time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT date_trunc('second',clock_timestamp())`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	now = now.UTC()
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession, AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: 5 * time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	continuation, err := mfa.NewPartialAuthContinuation(mfa.ContinuationSpec{ID: mfa.ContinuationID(continuationID), PrimaryProofID: auth.ProofID("primary-" + string(origin)), PrimaryProofDigest: fingerprint, PrimaryProofExpiresAt: now.Add(10 * time.Minute),
		TenantID: "tenant-a", SubjectID: "user-a", SourcePreAuthID: flow, Origin: "https://login.example.com", AllowedMethods: allowed, PolicyVersion: 1, FactorVersion: 3, RememberPolicy: remember,
		Purpose: "identity.mfa.complete", Audience: "identity", IssuedAt: now, ExpiresAt: now.Add(ttl), MaxAttempts: 3, AttemptsRemaining: 3, State: mfa.Pending, Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := encodeContinuationScope(continuation)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := continuation.ScopeDigest()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_mfa.continuations(tenant_id,continuation_id,user_id,source_preauth_id,origin_command_id,origin_purpose,origin_fingerprint,origin_generation,scope_digest,original_scope,state,version,max_attempts,attempts_remaining,issued_at,expires_at)
VALUES('tenant-a',$1,'user-a',$2,$3,'identity.magic-link.consume',$4,$9::numeric,$5,$6,1,1,3,3,$7,$8)`, string(continuationID), string(flow), originRaw, fingerprint[:], digest[:], wire, now, now.Add(ttl), generation); err != nil {
		t.Fatal("seed original partial-authentication continuation", err)
	}
	sel := &securityKeyCompletionSelection{scope: webauthnpg.SecurityKeyContinuationScope{ContinuationID: continuationID, PreAuthID: flow}, factorID: factorID, primary: origin,
		plan: kernel.MFACompletionPlan{ID: continuationID, UserID: "user-a", ScopeDigest: digest, PolicyVersion: 1, FactorVersion: 3, ContinuationVersion: 1}}
	sel.child = kernel.CapabilityPlan{CapabilityID: string(continuationID), Purpose: "identity.mfa.complete", ReplayKeyVersion: 1, ReplayDigest: sha256.Sum256([]byte(continuationID)), ProofFingerprint: [32]byte{5}, ExpiresAt: now.Add(time.Minute), MaxUses: 1}
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO public.capability_identity_one_use(tenant_id,purpose,replay_key_version,replay_digest,capability_id,proof_fingerprint,expires_at,max_uses) VALUES('tenant-a',$1,$2,$3,$4,$5,$6,$7)`,
		string(sel.child.Purpose), sel.child.ReplayKeyVersion, sel.child.ReplayDigest[:], sel.child.CapabilityID, sel.child.ProofFingerprint[:], sel.child.ExpiresAt, sel.child.MaxUses); err != nil {
		t.Fatal("seed original MFA completion child", err)
	}
	f.parent.completion = sel
	f.parent.assertionOptions = f.parent.createAssertionOptions
	return sel
}

func (f *securityKeyEnrollmentFixture) assertionChallenge(t *testing.T, keyID []byte) (string, string) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	options, err := f.service.BeginAssertion(f.ctx, webauthn.BeginAssertionRequest{Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "transport", CorrelationID: "security-key-signin"},
		UserHandle: bytes.Repeat([]byte{4}, 32), Origin: "https://login.example.com", AllowedCredentials: [][]byte{keyID}})
	if err != nil {
		t.Fatalf("identified security-key assertion options denied: %v (native %#v)", err, f.parent.completion.optionsErr)
	}
	ceremony, _ := options.Ceremony()
	var out string
	if err := options.TransferJSON(f.ctx, func(_ context.Context, b []byte) error {
		var wire struct {
			PublicKey struct {
				Challenge string `json:"challenge"`
			} `json:"publicKey"`
		}
		if err := json.Unmarshal(b, &wire); err != nil {
			return err
		}
		out = wire.PublicKey.Challenge
		return nil
	}); err != nil || out == "" {
		t.Fatal("assertion challenge delivery", err)
	}
	return ceremony.ID, out
}

func securityKeyAssertionResponse(t *testing.T, key *ecdsa.PrivateKey, id []byte, challenge string, count uint32) []byte {
	t.Helper()
	client, err := json.Marshal(map[string]any{"type": "webauthn.get", "challenge": challenge, "origin": "https://login.example.com", "crossOrigin": false})
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte("example.com"))
	auth := append(append([]byte{}, rp[:]...), 0x05)
	auth = append(auth, byte(count>>24), byte(count>>16), byte(count>>8), byte(count))
	h := sha256.Sum256(client)
	digest := sha256.Sum256(append(bytes.Clone(auth), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	wire, err := json.Marshal(map[string]any{"id": b64(id), "rawId": b64(id), "type": "public-key", "response": map[string]string{"clientDataJSON": b64(client), "authenticatorData": b64(auth), "signature": b64(sig), "userHandle": b64(bytes.Repeat([]byte{4}, 32))}})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

type securityKeyCompletionState struct {
	continuationState, remaining, uses int
	childState                         string
	credentialVersion                  int
}

func (f *securityKeyEnrollmentFixture) completionState(t *testing.T, sel *securityKeyCompletionSelection, keyID []byte) securityKeyCompletionState {
	t.Helper()
	var s securityKeyCompletionState
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT c.state,c.attempts_remaining,k.uses,k.state,(SELECT version::integer FROM webauthn.credentials WHERE credential_id=$3)
FROM identity_mfa.continuations c JOIN public.capability_identity_one_use k ON k.tenant_id=c.tenant_id AND k.capability_id=$2
WHERE c.tenant_id='tenant-a' AND c.continuation_id=$1`, string(sel.scope.ContinuationID), sel.child.CapabilityID, keyID).Scan(&s.continuationState, &s.remaining, &s.uses, &s.childState, &s.credentialVersion); err != nil {
		t.Fatal(err)
	}
	return s
}

func (f *securityKeyEnrollmentFixture) assert(t *testing.T, ceremonyID string, response []byte, credentialVersion uint64) (webauthn.VerifyAssertionRequest, webauthn.VerifiedAssertion, error) {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request := webauthn.VerifyAssertionRequest{Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "transport", CorrelationID: "security-key-signin"},
		CeremonyID: ceremonyID, Origin: "https://login.example.com", Response: response, ExpectedVersion: 1, ExpectedCredentialVersion: credentialVersion}
	verified, err := f.service.VerifyAssertion(f.ctx, request)
	return request, verified, err
}

// Native security-key second-factor completion: after password partial
// authentication left an original continuation that allows security keys, a
// genuine signed assertion with the confirmed key completes that continuation,
// finalizes its child and advances the protocol credential in one Work on
// PostgreSQL. The credential is derived from the verified assertion itself, so
// another credential of the user, including a primary passkey, cannot complete
// for the factor. Each issued options spends one attempt. Wrong keys, stale
// factor generations, inactive users, expired or non-security-key
// continuations, final denials and replays complete nothing. Session
// persistence is the session owner's; this proves the MFA owner's completion.
func TestSecurityKeyCompletionPostgres(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := []byte("selected-security-key")
	// One issued options call spent one of three attempts: Challenged.
	pending := securityKeyCompletionState{continuationState: int(mfa.Challenged), remaining: 2, childState: "issued", credentialVersion: 1}
	completed := securityKeyCompletionState{continuationState: int(mfa.Completed), remaining: 2, uses: 1, childState: "finalized", credentialVersion: 2}

	t.Run("commit-and-replay", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		sel := f.signin(t, signer, keyID, []string{"security-key"})
		ceremonyID, challenge := f.assertionChallenge(t, keyID)
		request, verified, err := f.assert(t, ceremonyID, securityKeyAssertionResponse(t, signer, keyID, challenge, 2), 1)
		if err != nil {
			t.Fatalf("genuine security-key completion denied: %v (native %T %v)", err, sel.lastErr, sel.lastErr)
		}
		if credential, ok := verified.Credential(); !ok || !bytes.Equal(credential.ID, keyID) {
			t.Fatal("completion returned no verified credential")
		}
		owner, original := sel.last, sel.lastResult
		if !owner.applied || owner.recorded.FactorID != sel.factorID || original.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("completion owner did not record the confirmed factor", owner.applyError)
		}
		if got := f.completionState(t, sel, keyID); got != completed {
			t.Fatalf("completion did not commit continuation, child and credential together: %+v", got)
		}
		if _, _, _, err := RequireRecordedSecurityKeyCompletion(f.ctx, kernel.Work{}, owner, owner.command, owner.locked); err == nil {
			t.Fatal("returned handle retained completion authority")
		}
		// Exact retry: the original command, replayed without Apply.
		_, retryErr := f.service.VerifyAssertion(f.ctx, request)
		var replayed webauthn.Replay
		again := sel.last
		if again == owner || !errors.As(retryErr, &replayed) || replayed.CommandID != request.Context.CommandID || again.entered || sel.lastErr != nil || sel.lastResult.Outcome != identity.CommitOutcomeCommitted || sel.lastResult.Binding != original.Binding {
			t.Fatalf("exact retry was not an original-command replay: %T %v (native %v)", retryErr, retryErr, sel.lastErr)
		}
		_, replay, err := f.assert(t, ceremonyID, securityKeyAssertionResponse(t, signer, keyID, challenge, 3), 2)
		if _, ok := replay.Credential(); err == nil || ok {
			t.Fatal("consumed ceremony replay completed again", err)
		}
		if got := f.completionState(t, sel, keyID); got != completed {
			t.Fatalf("replays changed completed state: %+v", got)
		}
	})

	// Options spend one attempt per round but never the last: with three
	// attempts two rounds are issued, the third is refused, and an earlier
	// round still completes at one remaining attempt without another charge.
	t.Run("options-attempts-bounded", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		sel := f.signin(t, signer, keyID, []string{"security-key"})
		firstCeremony, firstChallenge := f.assertionChallenge(t, keyID)
		f.assertionChallenge(t, keyID)
		id, _ := identity.NewCommandID()
		if _, err := f.service.BeginAssertion(f.ctx, webauthn.BeginAssertionRequest{Context: webauthn.CeremonyContext{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "transport", CorrelationID: "security-key-signin"},
			UserHandle: bytes.Repeat([]byte{4}, 32), Origin: "https://login.example.com", AllowedCredentials: [][]byte{keyID}}); err == nil {
			t.Fatal("options spent the continuation's last attempt")
		}
		if got := f.completionState(t, sel, keyID); got.continuationState != int(mfa.Challenged) || got.remaining != 1 {
			t.Fatalf("refused round changed the continuation: %+v", got)
		}
		if _, _, err := f.assert(t, firstCeremony, securityKeyAssertionResponse(t, signer, keyID, firstChallenge, 2), 1); err != nil {
			t.Fatalf("earlier option round could not complete at one remaining attempt: %v (native %v)", err, sel.lastErr)
		}
		if got := f.completionState(t, sel, keyID); got != (securityKeyCompletionState{continuationState: int(mfa.Completed), remaining: 1, uses: 1, childState: "finalized", credentialVersion: 2}) {
			t.Fatalf("completion charged another attempt or split effects: %+v", got)
		}
	})

	// Completion records only a continuation whose options round was charged:
	// one still Pending, with all attempts unspent, completes nothing.
	t.Run("uncharged-continuation-refused", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		sel := f.signin(t, signer, keyID, []string{"security-key"})
		ceremonyID, challenge := f.assertionChallenge(t, keyID)
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.continuations SET state=1,version=1,attempts_remaining=max_attempts WHERE tenant_id='tenant-a' AND continuation_id=$1`, string(sel.scope.ContinuationID)); err != nil {
			t.Fatal(err)
		}
		if _, verified, err := f.assert(t, ceremonyID, securityKeyAssertionResponse(t, signer, keyID, challenge, 2), 1); err == nil {
			if _, ok := verified.Credential(); ok {
				t.Fatal("uncharged continuation completed")
			}
		}
		if got := f.completionState(t, sel, keyID); got != (securityKeyCompletionState{continuationState: int(mfa.Pending), remaining: 3, childState: "released", credentialVersion: 1}) {
			t.Fatalf("refused completion changed state: %+v", got)
		}
	})

	t.Run("wrong-key", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		sel := f.signin(t, signer, keyID, []string{"security-key"})
		ceremonyID, challenge := f.assertionChallenge(t, keyID)
		attacker, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		_, verified, err := f.assert(t, ceremonyID, securityKeyAssertionResponse(t, attacker, keyID, challenge, 2), 1)
		var denied webauthn.Denied
		if _, ok := verified.Credential(); !errors.As(err, &denied) || ok || sel.last != nil {
			t.Fatal("wrong key was not denied before completion", err)
		}
		if got := f.completionState(t, sel, keyID); got != pending {
			t.Fatalf("wrong key changed state: %+v", got)
		}
	})

	// The same user's other credential, shaped like a primary passkey with no
	// security-key registration provenance, verifies at the protocol layer but
	// must not complete for the confirmed factor bound to a different key.
	t.Run("other-credential-for-factor", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		sel := f.signin(t, signer, keyID, []string{"security-key"})
		other := []byte("primary-passkey")
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range []struct {
			sql  string
			args []any
		}{
			{`CREATE TEMP TABLE cloned_credential ON COMMIT DROP AS SELECT * FROM webauthn.credentials WHERE credential_id=$1`, []any{keyID}},
			{`UPDATE cloned_credential SET credential_id=$1,record=jsonb_set(record,'{ID}',to_jsonb(encode($1,'base64')))`, []any{other}},
			{`INSERT INTO webauthn.credentials SELECT * FROM cloned_credential`, nil},
		} {
			if _, err := tx.Exec(f.ctx, st.sql, st.args...); err != nil {
				_ = tx.Rollback(f.ctx)
				t.Fatal("seed passkey-shaped credential", err)
			}
		}
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		ceremonyID, challenge := f.assertionChallenge(t, other)
		_, verified, err := f.assert(t, ceremonyID, securityKeyAssertionResponse(t, signer, other, challenge, 2), 1)
		var forbidden identity.ForbiddenError
		if _, ok := verified.Credential(); err == nil || ok || sel.last == nil || sel.last.applied || !errors.As(sel.last.applyError, &forbidden) {
			t.Fatal("another credential completed for the security-key factor", err, sel.last)
		}
		if got := f.completionState(t, sel, keyID); got != (securityKeyCompletionState{continuationState: int(mfa.Challenged), remaining: 2, childState: "released", credentialVersion: 1}) {
			t.Fatalf("refused other credential left effects: %+v", got)
		}
	})

	released := pending
	released.childState = "released"
	for _, c := range []struct {
		name    string
		allowed []string
		ttl     time.Duration
		setup   func(*securityKeyEnrollmentFixture, *securityKeyCompletionSelection)
		deny    bool
		applied bool
		want    securityKeyCompletionState
	}{
		{name: "method-not-allowed", allowed: []string{"totp"}},
		{name: "final-check-denial", allowed: []string{"security-key"}, deny: true, applied: true},
		{name: "stale-factor-generation", allowed: []string{"security-key"}, setup: func(f *securityKeyEnrollmentFixture, _ *securityKeyCompletionSelection) {
			if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
				panic(err)
			}
		}},
		{name: "another-factor", allowed: []string{"security-key"}, setup: func(_ *securityKeyEnrollmentFixture, sel *securityKeyCompletionSelection) {
			other, err := identity.NewCommandID()
			if err != nil {
				panic(err)
			}
			sel.factorID = string(other)
		}},
		{name: "expired-continuation", allowed: []string{"security-key"}, ttl: 3 * time.Second, setup: func(_ *securityKeyEnrollmentFixture, _ *securityKeyCompletionSelection) {
			time.Sleep(3200 * time.Millisecond)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newSecurityKeyEnrollmentFixture(t)
			ttl := c.ttl
			if ttl == 0 {
				ttl = 5 * time.Minute
			}
			sel := f.signinFor(t, signer, keyID, c.allowed, ttl)
			sel.denyCheck = c.deny
			ceremonyID, challenge := "", ""
			if c.name != "method-not-allowed" {
				ceremonyID, challenge = f.assertionChallenge(t, keyID)
			} else {
				// A continuation that does not allow security keys cannot even
				// issue options, and the refusal spends no attempt.
				if _, err := f.service.BeginAssertion(f.ctx, webauthn.BeginAssertionRequest{Context: webauthn.CeremonyContext{CommandID: identity.CommandID(mustNewCommandID(t)), TenantID: "tenant-a", UserID: "user-a", ActorID: "transport", CorrelationID: "security-key-signin"},
					UserHandle: bytes.Repeat([]byte{4}, 32), Origin: "https://login.example.com", AllowedCredentials: [][]byte{keyID}}); err == nil {
					t.Fatal("options issued for a continuation that does not allow security keys")
				}
				if got := f.completionState(t, sel, keyID); got.remaining != 3 || got.continuationState != int(mfa.Pending) {
					t.Fatalf("refused options spent an attempt: %+v", got)
				}
				return
			}
			if c.setup != nil {
				c.setup(f, sel)
			}
			_, verified, err := f.assert(t, ceremonyID, securityKeyAssertionResponse(t, signer, keyID, challenge, 2), 1)
			if _, ok := verified.Credential(); err == nil || ok {
				t.Fatal("completion was not refused", err)
			}
			if sel.last != nil {
				var forbidden identity.ForbiddenError
				if c.applied != sel.last.applied || !c.applied && !errors.As(sel.last.applyError, &forbidden) {
					t.Fatalf("refused at the wrong phase: applied=%t apply-error=%v", sel.last.applied, sel.last.applyError)
				}
			}
			want := released
			if sel.last == nil {
				want = pending
			}
			if got := f.completionState(t, sel, keyID); got != want {
				t.Fatalf("refused completion left effects: %+v want %+v (native %v)", got, want, sel.lastErr)
			}
		})
	}

	t.Run("inactive-user", func(t *testing.T) {
		f := newSecurityKeyEnrollmentFixture(t)
		sel := f.signin(t, signer, keyID, []string{"security-key"})
		ceremonyID, challenge := f.assertionChallenge(t, keyID)
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=version+1 WHERE tenant_id='tenant-a' AND user_id='user-a'`); err != nil {
			t.Fatal(err)
		}
		_, verified, err := f.assert(t, ceremonyID, securityKeyAssertionResponse(t, signer, keyID, challenge, 2), 1)
		if _, ok := verified.Credential(); err == nil || ok || sel.last != nil && sel.last.applied {
			t.Fatal("inactive user completed", err)
		}
		if got := f.completionState(t, sel, keyID); got.continuationState != int(mfa.Challenged) || got.uses != 0 || got.credentialVersion != 1 {
			t.Fatalf("inactive user changed completion state: %+v", got)
		}
	})
}

func mustNewCommandID(t *testing.T) string {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return string(id)
}
