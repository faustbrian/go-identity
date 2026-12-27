//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// FeatureAuditAttributes lets a SCIM update phase declare success-audit
// attributes; the phase stays the registered participant it checks itself
// against.
func (p *scimUpdatePhase) FeatureAuditAttributes(identity.FeatureOperation) []FeatureAuditAttribute {
	return p.auditAttributes
}

// capturingAuditPhase persists as the test audit phase does and keeps every
// record the kernel hands it.
type capturingAuditPhase struct {
	anonymousCreationAuditPhase
	persisted []audit.Record
}

func (p *capturingAuditPhase) PersistAudits(ctx context.Context, w Work) error {
	records, err := w.StagedAudits()
	if err != nil {
		return err
	}
	for _, r := range records {
		p.persisted = append(p.persisted, r.Record)
	}
	return p.anonymousCreationAuditPhase.PersistAudits(ctx, w)
}

// A real declaring contributor through PrepareCommandPlan, ReserveCommand,
// Begin, ApplyFeature and Commit: the persisted success audit carries the
// value copied from the command; a failure after success staging aborts with
// an audit that carries none; and a command missing a Required field is
// refused as invalid before any reservation.
func TestFeatureAuditAttributesThroughTheCoordinator(t *testing.T) {
	ctx, pool, _ := anonymousKernelDatabase(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_scim_update_effect(command_id text PRIMARY KEY,user_id text NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	schema := storageSchema()
	for i := range schema.Fields {
		schema.Fields[i].WriteAuthorization = identity.FieldWriteSystem
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: time.Second, AttributeSchemas: []identity.AttributeSchema{schema}, ProfileSchema: ProfileSchemaRef{ID: schema.ID, Version: schema.Version}})
	if err != nil {
		t.Fatal(err)
	}
	configuration := CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}
	schemaAttribute := FeatureAuditAttribute{Key: "scim.update_schema", Field: "scim.update.schema", Kind: FeatureAuditSafeID, Required: true}
	missing := FeatureAuditAttribute{Key: "scim.absent_field", Field: "scim.update.absent", Kind: FeatureAuditSafeID, Required: true}
	for _, mode := range []string{"commit", "final-check-failure", "missing-required"} {
		t.Run(mode, func(t *testing.T) {
			binding := codecBinding()
			binding.CommandID, _ = identity.NewCommandID()
			userID, _ := identity.NewSubjectID()
			binding.UserID = identity.UserID(userID)
			binding.ActorKind = authorization.SubjectServiceAccount
			seedRegistry, err := NewContributorRegistry([]Contributor{repository, &anonymousCreationAuditPhase{}, &recoveryLifecyclePhase{}})
			if err != nil {
				t.Fatal(err)
			}
			seedCoordinator, err := NewCoordinator(pool, seedRegistry, configuration)
			if err != nil {
				t.Fatal(err)
			}
			seedOwner, err := NewCreationUnitOfWork(seedCoordinator, repository, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1})
			if err != nil {
				t.Fatal(err)
			}
			seedCommand, err := identity.NewUserCreationCommand(identity.CreateUserCommand{Binding: binding, Status: identity.StatusActive, Attributes: storageValues()})
			if err != nil {
				t.Fatal(err)
			}
			if seeded, err := seedOwner.Execute(ctx, seedCommand); err != nil || seeded.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("kernel fixture creation", err)
			}
			binding.CommandID, _ = identity.NewCommandID()
			op := scimUserUpdateOperation("identity.scim.user-replace")
			binding.OperationID, binding.SchemaID, binding.SchemaVersion, binding.RecordID = op.OperationID, op.SchemaID, op.SchemaVersion, "scim-resource-"+string(userID)
			intent := SCIMUserUpdateIntent{Binding: binding, SchemaID: schema.ID, SchemaVersion: schema.Version, ExpectedVersion: 1}
			fields, err := SCIMUserUpdateFields(intent, schema)
			if err != nil {
				t.Fatal(err)
			}
			command := featureCodecCommand(t, identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
			domain, err := NewSCIMUserUpdateDomain(repository)
			if err != nil {
				t.Fatal(err)
			}
			attrs := []FeatureAuditAttribute{schemaAttribute}
			if mode == "missing-required" {
				attrs = append(attrs, missing)
			}
			phase := &scimUpdatePhase{domain: domain, expected: command, intent: intent, mode: mode, auditAttributes: attrs}
			audits := &capturingAuditPhase{}
			registry, err := NewContributorRegistry([]Contributor{repository, audits, &recoveryLifecyclePhase{}, phase})
			if err != nil {
				t.Fatal(err)
			}
			coordinator, err := NewCoordinator(pool, registry, configuration)
			if err != nil {
				t.Fatal(err)
			}
			_, _, plan := featurePlanFixture(t)
			plan.Contributors, plan.Feature, plan.SubjectType = registry.Descriptors(), &FeatureRegistration{Contributor: phase.Descriptor(), Operation: op}, "scim_user"
			plan.SCIMUserUpdate = &SCIMUserUpdatePlan{ExpectedVersion: 1}
			plan.Lifecycle = &LifecyclePlan{EventType: "identity.scim.user_updated.v1", BeforeVersion: 7, AfterVersion: 8}
			plan.Audits[0].EventType, plan.Audits[0].RetentionClass = op.OperationID, "protected"
			seed, err := securityMutationAudit(ctx, binding, 7, 8, time.Now().UTC().Truncate(time.Microsecond), "committed", op.OperationID, "scim_user", binding.RecordID, "protected", true)
			if err != nil {
				t.Fatal(err)
			}
			plan.Audits[0].BindingDigest, err = FeatureAuditBindingDigest(binding, op, "scim_user", seed)
			if err != nil {
				t.Fatal(err)
			}
			plan, err = coordinator.PrepareCommandPlan(binding, command, plan)
			if mode == "missing-required" {
				var invalid identity.InvalidInputError
				if !errors.As(err, &invalid) {
					t.Fatal("a command missing a required audit field was not refused as invalid", err)
				}
				raw, _ := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
				var journaled int
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE command_id=$1`, raw).Scan(&journaled); err != nil || journaled != 0 {
					t.Fatal("a refused command reached the journal", journaled, err)
				}
				return
			}
			if err != nil {
				t.Fatal("plan", err)
			}
			reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
			if err != nil {
				t.Fatal(err)
			}
			work, err := coordinator.Begin(ctx, reservation)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = coordinator.Abort(work, identity.UnavailableError{}) }()
			result, applyErr := coordinator.ApplyFeature(ctx, work, command)
			if applyErr != nil {
				t.Fatal("apply", applyErr)
			}
			result, err = coordinator.Commit(work, result)
			// The abort path persists in a fresh Work after rolling back the
			// success Work, so its record is the last one handed over.
			last := audits.persisted[len(audits.persisted)-1]
			got, carried := last.Attributes()["scim.update_schema"]
			switch mode {
			case "commit":
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || len(audits.persisted) != 1 || last.Outcome() != audit.OutcomeSucceeded || got != schema.ID {
					t.Fatal("the success audit did not carry the copied value", result.Outcome, err, got)
				}
			case "final-check-failure":
				if err == nil || result.Outcome != identity.CommitOutcomeNotCommitted || last.Outcome() == audit.OutcomeSucceeded || carried {
					t.Fatal("the abort after success staging carried the declared attribute or did not abort", result.Outcome, err, carried)
				}
				var durable, succeeded int
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE succeeded) FROM public.identity_test_audits WHERE command_id=$1`, string(binding.CommandID)).Scan(&durable, &succeeded); err != nil || durable != 1 || succeeded != 0 {
					t.Fatal("the rolled-back success audit survived the abort", durable, succeeded, err)
				}
			}
		})
	}
}
