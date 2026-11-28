//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	ssopg "github.com/faustbrian/go-sso/postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

// This test-only participant exercises admission in real coordinator Work.
// Its only mutation is a sentinel; it does not implement enforcement policy.
type referenceEnforcementAdminWork struct {
	service          *ssopg.EnforcementAdminAdmissionService
	admission        ssopg.EnforcementAdminAdmission
	csrf             session.CSRFToken
	command          identity.Command
	applied          bool
	checked          bool
	expireAfterApply bool
}

func (*referenceEnforcementAdminWork) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.enforcement", Version: 1}
}

func (p *referenceEnforcementAdminWork) FeatureOperations() []identity.FeatureOperation {
	f, _ := p.command.Feature()
	return []identity.FeatureOperation{f.Operation}
}

func (p *referenceEnforcementAdminWork) ValidateFeatureCommand(c identity.Command, plan kernel.CommandPlan) error {
	if c != p.command || plan.Feature == nil || plan.Feature.Contributor != p.Descriptor() || plan.Lifecycle == nil || plan.SubjectType != "organization" {
		return identity.ForbiddenError{}
	}
	return nil
}

func (p *referenceEnforcementAdminWork) ApplyFeature(ctx context.Context, w kernel.Work, c identity.Command) (identity.FeatureReceipt, error) {
	if err := p.service.RequireForUpdate(ctx, w, p, c, p.admission, p.csrf); err != nil {
		return identity.FeatureReceipt{}, err
	}
	f, _ := c.Feature()
	if _, err := w.Exec(ctx, `INSERT INTO public.reference_enforcement_admin_effects(command_id) VALUES($1)`, string(f.Binding.CommandID)); err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	if p.expireAfterApply {
		// Advance real primary time beyond the original actual ACL deadline,
		// after the protected effect but before the coordinator's final check.
		if _, err := w.Exec(ctx, `SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM ($1::timestamptz - clock_timestamp()))))`, p.admission.ValidUntil().Add(20*time.Millisecond)); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	return identity.FeatureReceipt{Operation: f.Operation, BeforeVersion: 1, AfterVersion: 2}, nil
}

func (p *referenceEnforcementAdminWork) CheckFeatureCommit(ctx context.Context, w kernel.Work, c identity.Command) error {
	p.checked = true
	return p.service.RequireForUpdate(ctx, w, p, c, p.admission, p.csrf)
}

func (*referenceEnforcementAdminWork) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, nil
}

func (f *referenceEnforcementAdminFixture) proveWorkAdmission(t *testing.T, ctx context.Context, stores liveStores, authenticated session.Session, cookie session.Token, service *ssopg.EnforcementAdminAdmissionService, admission ssopg.EnforcementAdminAdmission, csrf session.CSRFToken) {
	t.Helper()
	actor, err := authenticated.Bindings()
	if err != nil || actor.UserID != f.owner {
		t.Fatal("original enforcement actor unavailable", err)
	}
	factor, err := authenticated.MFAAuthentication().Bindings()
	if err != nil || factor.Method != "totp" {
		t.Fatal("original enforcement factor unavailable", err)
	}
	if _, err := stores.pool.Raw().Exec(ctx, `CREATE TABLE public.reference_enforcement_admin_effects(command_id text PRIMARY KEY)`); err != nil {
		t.Fatal("create test-only protected effect", err)
	}
	for _, name := range []string{"exact original authority commits", "wrong CSRF rolls back", "foreign organization rolls back", "actual policy expires after effect"} {
		t.Run(name, func(t *testing.T) {
			id, err := identity.NewCommandID()
			if err != nil {
				t.Fatal(err)
			}
			op := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.enforcement.update", SchemaID: "identity.sso.enforcement.update.native-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
			binding := identity.CommandBinding{CommandID: id, TenantID: actor.TenantID, UserID: actor.UserID, ActorID: identity.ActorID(actor.UserID), ActorKind: authorization.SubjectUser, OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: 1, PolicyID: "reference-enforcement", PolicyVersion: 9, RecordID: string(f.organization), CorrelationID: string(id)}
			if name == "foreign organization rolls back" {
				foreign, err := identity.NewSubjectID()
				if err != nil {
					t.Fatal(err)
				}
				binding.RecordID = string(foreign)
			}
			command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: []identity.FeatureField{
				{Name: "sso.enforcement.recovery.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(f.organization)}},
				{Name: "sso.enforcement.recovery.user", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(actor.UserID)}},
				{Name: "sso.enforcement.recovery.factor", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: factor.FactorID}},
				{Name: "sso.enforcement.recovery.enrollment-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: factor.EnrollmentVersion}},
				{Name: "sso.enforcement.recovery.factor-authority-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: factor.FactorAuthorityVersion}},
			}})
			if err != nil {
				t.Fatal("construct exact enforcement Work command", err)
			}
			phase := &referenceEnforcementAdminWork{service: service, admission: admission, csrf: csrf, command: command}
			if name == "actual policy expires after effect" {
				var now time.Time
				if err := stores.pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
					t.Fatal(err)
				}
				phase.service, err = ssopg.NewEnforcementAdminAdmissionService(stores.pool, f.admissionConfiguration(t, now.Add(time.Second)))
				if err != nil {
					t.Fatal(err)
				}
				phase.admission, err = phase.service.Observe(ctx, ssopg.EnforcementAdminRequest{TenantID: actor.TenantID, OrganizationID: f.organization, Cookie: cookie, CSRF: csrf})
				if err != nil {
					t.Fatal("observe original short actual ACL policy", err)
				}
				phase.expireAfterApply = true
			}
			if name == "wrong CSRF rolls back" {
				phase.csrf, err = session.NewCSRFToken()
				if err != nil {
					t.Fatal(err)
				}
			}
			coordinator, plan := f.enforcementWorkCoordinator(t, stores, phase)
			reservation, result, err := coordinator.ReserveCommand(ctx, binding, command, plan)
			if err != nil || reservation == (kernel.Reservation{}) {
				t.Fatal("reserve real enforcement Work", err)
			}
			work, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal("begin real enforcement Work", err)
			}
			defer coordinator.Abort(work, identity.UnavailableError{})
			result, err = coordinator.ApplyFeature(ctx, work, command)
			if err != nil {
				result, err = coordinator.Abort(work, err)
			} else {
				result, err = coordinator.Commit(work, result)
			}
			commandBytes, errDecode := base64.RawURLEncoding.DecodeString(string(id))
			if errDecode != nil {
				t.Fatal(errDecode)
			}
			var count, auditCount, eventCount int
			if readErr := stores.pool.Raw().QueryRow(ctx, `SELECT
				(SELECT count(*) FROM public.reference_enforcement_admin_effects WHERE command_id=$1),
				(SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$2 AND r.action='identity.sso.enforcement.update' AND r.outcome=1),
				(SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.command_id=$2 AND m.topic='sso.enforcement.updated.v1')`, string(id), commandBytes).Scan(&count, &auditCount, &eventCount); readErr != nil {
				t.Fatal("read protected effect after completion", readErr)
			}
			if name == "exact original authority commits" {
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || count != 1 || auditCount != 1 || eventCount != 1 || !phase.applied || !phase.checked {
					t.Fatal("exact real password/TOTP authority did not commit sentinel/audit/lifecycle through final check", err, result.Outcome, count, auditCount, eventCount, phase.applied, phase.checked)
				}
			} else {
				if err == nil || result.Outcome == identity.CommitOutcomeCommitted || count != 0 || auditCount != 0 || eventCount != 0 {
					t.Fatal("invalid enforcement authority retained protected effect/audit/lifecycle", err, result.Outcome, count, auditCount, eventCount)
				}
				if phase.expireAfterApply {
					if !phase.applied || !phase.checked {
						t.Fatal("policy expiry did not reach final authority check after protected effect")
					}
				} else if phase.applied {
					t.Fatal("invalid enforcement authority reached protected effect")
				}
			}
		})
	}
}

func (f *referenceEnforcementAdminFixture) enforcementWorkCoordinator(t *testing.T, stores liveStores, phase *referenceEnforcementAdminWork) (*kernel.Coordinator, kernel.CommandPlan) {
	t.Helper()
	domain, err := kernel.NewRepository(stores.pool, kernel.Config{MaximumDuration: 4 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, audits, outbox, phase})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(stores.pool, registry, f.configuration.OTP.Coordinator)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := phase.command.Feature()
	binding := spec.Binding
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC().Truncate(time.Microsecond), Action: binding.OperationID, Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "organization", ID: binding.RecordID}, Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: "9"}, Changes: audit.ChangeSetInput{Redacted: true}, Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": "organization", "aggregate.id": binding.RecordID, "aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, spec.Operation, "organization", seed)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, phase.command, kernel.CommandPlan{
		Contributors: registry.Descriptors(), SubjectType: "organization", Feature: &kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: spec.Operation},
		Lifecycle: &kernel.LifecyclePlan{EventType: "sso.enforcement.updated.v1", BeforeVersion: 1, AfterVersion: 2},
		Audits:    []kernel.AuditPlan{{EventType: binding.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}},
	})
	if err != nil {
		t.Fatal("prepare real enforcement Work plan", err)
	}
	return coordinator, plan
}
