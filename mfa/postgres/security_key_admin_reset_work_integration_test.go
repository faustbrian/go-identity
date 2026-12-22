//go:build integration

package mfapostgres

import (
	"context"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/mfa"
	kernel "github.com/faustbrian/go-identity/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// securityKeyResetWorkOwner borrows a real coordinator Work and runs the
// selected native-all reset effect through Work.Query and Work.Exec, whose
// row reads are budgeted. The approval admission is not exercised: the reset
// command itself commits only with its approval and cascade participants, so
// this owner aborts after observing the staged effect inside the Work.
type securityKeyResetWorkOwner struct {
	command identity.Command
	intent  mfa.AdminMFAResetIntent
	binding identity.CommandBinding
	staged  error
	pending int
}

func (*securityKeyResetWorkOwner) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "identity/mfa/postgres", ContractID: "identity.mfa", Version: 1}
}
func (*securityKeyResetWorkOwner) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{securityKeyResetWorkOperation()}
}
func (p *securityKeyResetWorkOwner) ValidateFeatureCommand(c identity.Command, _ kernel.CommandPlan) error {
	if c != p.command {
		return identity.ForbiddenError{}
	}
	return nil
}
func (p *securityKeyResetWorkOwner) ApplyFeature(ctx context.Context, w kernel.Work, _ identity.Command) (identity.FeatureReceipt, error) {
	store := adminMFAResetFactorEffectStore{
		query: func(ctx context.Context, query string, args ...any) (adminMFAResetEffectRows, error) {
			return w.Query(ctx, query, args...)
		},
		exec: w.Exec,
	}
	effect, err := lockAdminMFAResetFactorEffect(ctx, store, p.binding, p.intent, FactorProfiles{OTP: true, SecurityKeys: true})
	if err == nil {
		err = stageAdminMFAResetFactorEffect(ctx, store, effect)
	}
	p.staged = err
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	rows, err := w.Query(ctx, `SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id='tenant-a' AND user_id='user-a'`)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if rows.Next() {
		_ = rows.Scan(&p.pending)
	}
	rows.Close()
	return identity.FeatureReceipt{}, identity.ForbiddenError{}
}
func (*securityKeyResetWorkOwner) CheckFeatureCommit(context.Context, kernel.Work, identity.Command) error {
	return identity.ForbiddenError{}
}
func (*securityKeyResetWorkOwner) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func securityKeyResetWorkOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "identity/mfa", OperationID: "identity.mfa.security-key-reset-fixture", SchemaID: "mfa-security-key-reset-fixture", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// More pending security-key enrollments than a Work may read (256) must still
// be erased by a selected native-all reset inside a real coordinator Work.
func TestSecurityKeyAdminResetUnboundedPendingWorkPostgres(t *testing.T) {
	f := newSecurityKeyEnrollmentFixture(t)
	devices, err := (TrustedDeviceIssueMigrationSource{Version: 20}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, devices[0].UpSQL()); err != nil {
		t.Fatal("trusted device history", err)
	}
	const pending = 300
	for _, statement := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
SELECT decode(md5('reset-pending-'||i),'hex'),'tenant-a','identity.mfa.security-key-register-options',decode(repeat('01',32),'hex'),1,decode('01','hex') FROM generate_series(1,$1) i`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT decode(md5('reset-pending-'||i),'hex'),'tenant-a','identity.mfa.security-key-register-options' FROM generate_series(1,$1) i`,
		`INSERT INTO identity_mfa.security_key_enrollments(tenant_id,user_id,factor_id,row_version,authority_version,rp_id,origin,rp_version,user_handle,created_command_id,created_purpose,created_at,expires_at)
SELECT 'tenant-a','user-a',rtrim(translate(encode(decode(md5('reset-factor-'||i),'hex'),'base64'),'+/','-_'),'='),1,1,'example.com','https://login.example.com',1,decode(repeat('04',32),'hex'),decode(md5('reset-pending-'||i),'hex'),'identity.mfa.security-key-register-options',clock_timestamp(),clock_timestamp()+interval '5 minutes' FROM generate_series(1,$1) i`,
	} {
		if _, err := f.pool.Raw().Exec(f.ctx, statement, pending); err != nil {
			t.Fatal("seed pending security keys", err)
		}
	}
	intent, err := mfa.NewAdminMFAResetIntent(mfa.AdminMFAResetIntentSpec{TenantID: "tenant-a", UserID: "user-a", AdministratorID: "admin-a", ApproverID: "approver-a", Target: mfa.AllFactors, ExpectedAuthorityVersion: 1, Reason: "abandoned enrollments"})
	if err != nil {
		t.Fatal(err)
	}
	resetID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := securityKeyResetWorkOperation()
	b := identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "user-a", ActorID: "admin-a", ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "reset-fixture", PolicyVersion: 1, CorrelationID: "reset-fixture", RecordID: "user-a"}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op})
	if err != nil {
		t.Fatal(err)
	}
	owner := &securityKeyResetWorkOwner{command: command, intent: intent,
		binding: identity.CommandBinding{CommandID: resetID, TenantID: "tenant-a", UserID: "user-a", ActorID: "admin-a", ActorKind: authorization.SubjectUser, OperationID: "identity.admin.mfa-reset"}}
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	auditing, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, auditing, lifecycle, owner})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, f.parent.config)
	if err != nil {
		t.Fatal(err)
	}
	life := kernel.LifecyclePlan{EventType: "factor.reset-fixture.v1", BeforeVersion: 1, AfterVersion: 2}
	builder, _ := audit.NewBuilder(audit.BuilderConfig{})
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: b.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "factor", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: "1"},
		Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "factor", "aggregate.id": b.RecordID,
			"aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(b, op, "factor", seed)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(b, command, kernel.CommandPlan{Contributors: registry.Descriptors(), SubjectType: "factor", Feature: &kernel.FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}, Lifecycle: &life,
		Audits: []kernel.AuditPlan{{EventType: b.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}}})
	if err != nil {
		t.Fatal(err)
	}
	reservation, _, err := coordinator.ReserveCommand(f.ctx, b, command, plan)
	if err != nil || reservation == (kernel.Reservation{}) {
		t.Fatal("reservation", err)
	}
	w, err := coordinator.Begin(f.ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.ApplyFeature(f.ctx, w, command); err == nil {
		t.Fatal("fixture owner unexpectedly committed")
	}
	_, _ = coordinator.Abort(w, identity.ForbiddenError{})
	if owner.staged != nil || owner.pending != 0 {
		t.Fatal("selected reset could not erase more pending keys than a Work may read", owner.staged, owner.pending)
	}
	var remaining int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_mfa.security_key_enrollments WHERE tenant_id='tenant-a' AND user_id='user-a'`).Scan(&remaining); err != nil || remaining != pending {
		t.Fatal("aborted Work did not roll the erase back", remaining, err)
	}
}
