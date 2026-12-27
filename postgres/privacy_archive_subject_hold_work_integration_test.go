//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// This trusted test contributor proves native Work ownership, not session,
// administrator or policy authorization for a production hold command.
type privacyArchiveHoldWorkPhase struct {
	expected identity.Command
	keys     []identity.PrivacyExportEvidenceKey
	mode     string
	before   uint64
	applied  bool
	checked  bool
}

var _ FeatureCommitContributor = (*privacyArchiveHoldWorkPhase)(nil)

func (*privacyArchiveHoldWorkPhase) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/session/postgres", ContractID: "identity.privacy_export.hold", Version: 1}
}

func (*privacyArchiveHoldWorkPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{PrivacyArchiveHoldPlaceRegistration().Operation, PrivacyArchiveHoldReleaseRegistration().Operation}
}

func (p *privacyArchiveHoldWorkPhase) ValidateFeatureCommand(command identity.Command, _ CommandPlan) error {
	if command != p.expected {
		return invalidPlan()
	}
	return nil
}

func (p *privacyArchiveHoldWorkPhase) ApplyFeature(ctx context.Context, w Work, command identity.Command) (identity.FeatureReceipt, error) {
	if p.mode == "missing-lock" {
		return w.ApplyPrivacyArchiveHold(ctx, p, command, p.keys)
	}
	if err := w.LockPrivacyArchiveHoldSubjects(ctx, p, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	if p.mode == "missing-receipt" {
		return identity.FeatureReceipt{}, nil
	}
	if p.mode == "forged-receipt" {
		spec, _ := command.Feature()
		return identity.FeatureReceipt{Operation: spec.Operation, BeforeVersion: p.before, AfterVersion: p.before + 1}, nil
	}
	receipt, err := w.ApplyPrivacyArchiveHold(ctx, p, command, p.keys)
	p.applied = err == nil
	return receipt, err
}

func (p *privacyArchiveHoldWorkPhase) CheckFeatureCommit(ctx context.Context, _ Work, command identity.Command) error {
	if command != p.expected {
		return invalidWork()
	}
	p.checked = true
	if p.mode == "authority-changed" {
		return identity.ForbiddenError{}
	}
	return ctx.Err()
}

func (*privacyArchiveHoldWorkPhase) RecoverParticipant(context.Context, RecoveryWork) (RecoveryStatus, error) {
	return RecoveryUnknown, nil
}

type privacyArchiveHoldWorkAudit struct {
	anonymousCreationAuditPhase
	command identity.Command
	event   string
}

func (p *privacyArchiveHoldWorkAudit) PersistAudits(ctx context.Context, w Work) error {
	spec, valid := p.command.Feature()
	records, err := w.StagedAudits()
	if err != nil {
		return err
	}
	if !valid || len(records) != 1 || w.state.binding != spec.Binding || records[0].Feature != spec.Operation ||
		records[0].SubjectType != "privacy_archive_hold" || records[0].Plan.EventType != p.event ||
		records[0].Plan.RetentionClass != "protected" || records[0].Record.Action() != p.event ||
		records[0].Record.Subject().Type() != "privacy_archive_hold" || records[0].Record.Subject().ID() != spec.Binding.RecordID {
		return invalidWork()
	}
	return p.anonymousCreationAuditPhase.PersistAudits(ctx, w)
}

type privacyArchiveHoldWorkLifecycle struct {
	recoveryLifecyclePhase
	command identity.Command
	event   string
	before  uint64
}

func (p *privacyArchiveHoldWorkLifecycle) PersistLifecycle(ctx context.Context, w Work) error {
	spec, valid := p.command.Feature()
	records, err := w.StagedLifecycle()
	if err != nil {
		return err
	}
	if !valid || len(records) != 1 || records[0].CommandID != spec.Binding.CommandID || records[0].TenantID != spec.Binding.TenantID ||
		records[0].UserID != spec.Binding.UserID || records[0].OperationID != spec.Operation.OperationID ||
		records[0].SubjectType != "privacy_archive_hold" || records[0].SubjectID != spec.Binding.RecordID ||
		records[0].EventType != p.event || records[0].BeforeVersion != p.before || records[0].AfterVersion != p.before+1 {
		return invalidWork()
	}
	return p.recoveryLifecyclePhase.PersistLifecycle(ctx, w)
}

func TestPrivacyArchiveHoldWorkPostgres(t *testing.T) {
	ctx, pool, repo := anonymousKernelDatabase(t)
	history, err := (PrivacyExportJobMigrationSource{Base: PrivacyExportMigrationSource{
		Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 30}, Version: 31}).Load(ctx)
	if err != nil {
		t.Fatal("load native archive-hold admission history", err)
	}
	for _, migration := range history {
		if migration.Version() >= 30 {
			if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
				t.Fatal("install native archive-hold admission history", err)
			}
		}
	}
	key, err := identity.NewPrivacyExportEvidenceKey(1, [32]byte{119})
	if err != nil {
		t.Fatal("configure retained archive-hold evidence key", err)
	}
	for _, release := range []bool{false, true} {
		name := "place"
		if release {
			name = "release"
		}
		for _, mode := range []string{"commit", "missing-lock", "missing-receipt", "forged-receipt", "audit-failure", "authority-changed"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				newID := func() identity.SubjectID {
					t.Helper()
					id, err := identity.NewSubjectID()
					if err != nil {
						t.Fatal("archive-hold fixture identity entropy", err)
					}
					return id
				}
				tenant, target, actor, actorSession := newID(), newID(), newID(), newID()
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version,authority_version)
VALUES($1,$2,'active',1,1),($1,$3,'active',1,1)`, string(tenant), string(target), string(actor)); err != nil {
					t.Fatal("seed exact trusted hold target and distinct human actor", err)
				}
				phase := &privacyArchiveHoldWorkPhase{keys: []identity.PrivacyExportEvidenceKey{key}}
				audits, lifecycle := &privacyArchiveHoldWorkAudit{}, &privacyArchiveHoldWorkLifecycle{}
				registry, err := NewContributorRegistry([]Contributor{repo, audits, lifecycle, phase})
				if err != nil {
					t.Fatal("register exact native archive-hold participant", err)
				}
				coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute,
					CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {120}}})
				if err != nil {
					t.Fatal("compose native archive-hold coordinator", err)
				}
				prepare := func(placing bool, expected uint64) (identity.CommandBinding, identity.Command, CommandPlan) {
					t.Helper()
					registration := PrivacyArchiveHoldPlaceRegistration()
					event, auditEvent := "privacy.archive_hold_placed.v1", "identity.privacy_export.place_hold"
					operationID := "identity.privacy-export.hold-place"
					if !placing {
						registration = PrivacyArchiveHoldReleaseRegistration()
						event, auditEvent = "privacy.archive_hold_released.v1", "identity.privacy_export.release_hold"
						operationID = "identity.privacy-export.hold-release"
					}
					wantOperation := identity.FeatureOperation{Owner: "identity/postgres", OperationID: operationID, SchemaID: operationID + ".native-v1",
						SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequential}
					if registration.Contributor != phase.Descriptor() || registration.Operation != wantOperation {
						t.Fatal("native hold execution selected a different owner or operation contract")
					}
					commandID, err := identity.NewCommandID()
					if err != nil {
						t.Fatal("archive-hold command entropy", err)
					}
					binding := identity.CommandBinding{CommandID: commandID, TenantID: identity.TenantID(tenant), UserID: identity.UserID(target),
						ActorID: identity.ActorID(actor), ActorKind: authorization.SubjectUser, RecordID: string(target),
						OperationID: operationID, SchemaID: wantOperation.SchemaID, SchemaVersion: 1,
						PolicyID: "archive-hold-work-test", PolicyVersion: 1, CorrelationID: "archive-hold-work-test"}
					command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: wantOperation, Fields: []identity.FeatureField{
						{Name: "archive-hold.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: expected}},
						{Name: "archive-hold.actor-session", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(actorSession)}},
						{Name: "archive-hold.actor-session-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: 1}},
						{Name: "archive-hold.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "legal-retention"}},
					}})
					if err != nil {
						t.Fatal("construct exact typed archive-hold command", err)
					}
					phase.expected, phase.before, phase.applied, phase.checked = command, expected, false, false
					audits.command, audits.event, audits.successAttempted = command, auditEvent, false
					lifecycle.command, lifecycle.event, lifecycle.before = command, event, expected
					seed, err := securityMutationAudit(ctx, binding, expected, expected+1, time.Now().UTC().Truncate(time.Microsecond),
						"committed", auditEvent, "privacy_archive_hold", binding.RecordID, "protected", true)
					if err != nil {
						t.Fatal("bind required archive-hold security audit", err)
					}
					digest, err := FeatureAuditBindingDigest(binding, wantOperation, "privacy_archive_hold", seed)
					if err != nil {
						t.Fatal("derive exact archive-hold audit binding", err)
					}
					plan, err := coordinator.PrepareCommandPlan(binding, command, CommandPlan{
						Contributors: registry.Descriptors(), Feature: &registration, SubjectType: "privacy_archive_hold",
						Lifecycle: &LifecyclePlan{EventType: event, BeforeVersion: expected, AfterVersion: expected + 1},
						Audits: []AuditPlan{{EventType: auditEvent, SchemaVersion: 1, BindingDigest: digest, RetentionClass: "protected",
							RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 4096, MaxAggregateBytes: 4096, Required: true}},
					})
					if err != nil {
						t.Fatal("prepare exact native archive-hold Work plan", err)
					}
					return binding, command, plan
				}
				execute := func(binding identity.CommandBinding, command identity.Command, plan CommandPlan) (identity.CommandResult, error) {
					t.Helper()
					reservation, result, err := coordinator.ReserveCommand(ctx, binding, command, plan)
					if err != nil || reservation.state == nil {
						return result, err
					}
					work, err := coordinator.Begin(ctx, reservation)
					if err != nil {
						return identity.CommandResult{}, err
					}
					defer coordinator.Abort(work, identity.UnavailableError{})
					result, err = coordinator.ApplyFeature(ctx, work, command)
					if err != nil {
						aborted, _ := coordinator.Abort(work, err)
						return aborted, err
					}
					return coordinator.Commit(work, result)
				}
				readSubject := func() string {
					t.Helper()
					var state string
					if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(u) ORDER BY user_id)::text FROM identity.users u
WHERE tenant_id=$1 AND user_id IN ($2,$3)`, string(tenant), string(target), string(actor)).Scan(&state); err != nil {
						t.Fatal("read exact archive-hold target and actor state", err)
					}
					return state
				}
				if release {
					binding, command, plan := prepare(true, 1)
					result, err := execute(binding, command, plan)
					if err != nil || result.Outcome != identity.CommitOutcomeCommitted || !phase.applied {
						t.Fatal("native placement did not establish the release predecessor", err)
					}
				}
				before := uint64(1)
				if release {
					before = 2
				}
				phase.mode, audits.fail = mode, mode == "audit-failure"
				binding, command, plan := prepare(!release, before)
				if mode == "commit" {
					for label, alter := range map[string]func(*CommandPlan){
						"audit omitted":       func(p *CommandPlan) { p.Audits = nil },
						"lifecycle omitted":   func(p *CommandPlan) { p.Lifecycle = nil },
						"wrapper substituted": func(p *CommandPlan) { p.MagicLinkRequestAcceptance = true },
						"ordinary audit substituted": func(p *CommandPlan) {
							p.Audits = append([]AuditPlan(nil), p.Audits...)
							p.Audits[0].RetentionClass = "standard"
						},
					} {
						changed := plan
						alter(&changed)
						if _, err := coordinator.PrepareCommandPlan(binding, command, changed); err == nil {
							t.Fatalf("admitted an open archive hold plan: %s", label)
						}
					}
					alias := plan.Feature.Operation
					alias.OperationID += "-alias"
					if featureContributorOwns(plan.Feature.Contributor, alias) {
						t.Fatal("admitted a different operation on the closed archive hold schema")
					}
				}
				original := readSubject()
				result, executeErr := execute(binding, command, plan)
				var successAudits, lifecycleEvents int
				if err := pool.Raw().QueryRow(ctx, `SELECT
(SELECT count(*) FROM public.identity_test_audits WHERE command_id=$1 AND succeeded),
(SELECT count(*) FROM public.identity_test_lifecycle WHERE command_id=$1)`, string(binding.CommandID)).Scan(&successAudits, &lifecycleEvents); err != nil {
					t.Fatal("read atomic hold Work audit and lifecycle effects", err)
				}
				if mode != "commit" {
					if executeErr == nil || result.Outcome == identity.CommitOutcomeCommitted || readSubject() != original || successAudits != 0 || lifecycleEvents != 0 {
						t.Fatal("failed or forged hold Work escaped atomic rollback", executeErr)
					}
					if mode == "audit-failure" && (!phase.applied || !audits.successAttempted) {
						t.Fatal("audit rollback fixture did not reach a real hold mutation and required audit write")
					}
					if mode == "authority-changed" && (!phase.applied || !phase.checked) {
						t.Fatal("authority rollback fixture did not veto the actual mutation at commit")
					}
					return
				}
				if executeErr != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil ||
					result.Feature.Operation != plan.Feature.Operation || result.Feature.BeforeVersion != before || result.Feature.AfterVersion != before+1 ||
					!phase.applied || !phase.checked || successAudits != 1 || lifecycleEvents != 1 {
					t.Fatal("native hold Work did not commit its exact receipt, protected audit and lifecycle once", executeErr)
				}
				var held bool
				var holdVersion, epoch uint64
				if err := pool.Raw().QueryRow(ctx, `SELECT legal_hold,legal_hold_version,privacy_epoch FROM identity.users WHERE tenant_id=$1 AND user_id=$2`,
					string(tenant), string(target)).Scan(&held, &holdVersion, &epoch); err != nil || held == release || holdVersion != before+1 || epoch != 2 {
					t.Fatal("committed hold Work changed the wrong version, epoch or target state", err)
				}
				if err := pool.Raw().QueryRow(ctx, `SELECT legal_hold,legal_hold_version,privacy_epoch FROM identity.users WHERE tenant_id=$1 AND user_id=$2`,
					string(tenant), string(actor)).Scan(&held, &holdVersion, &epoch); err != nil || held || holdVersion != 1 || epoch != 1 {
					t.Fatal("hold Work changed the distinct human actor instead of only its exact target", err)
				}
				commandBytes, err := base64.RawURLEncoding.Strict().DecodeString(string(binding.CommandID))
				if err != nil {
					t.Fatal("decode native hold command journal identity", err)
				}
				var journalState string
				if err := pool.Raw().QueryRow(ctx, `SELECT state FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`,
					string(tenant), commandBytes).Scan(&journalState); err != nil || journalState != "committed" {
					t.Fatal("hold success lacks the exact committed primary receipt", err)
				}
				persisted := readSubject()
				phase.applied, phase.checked = false, false
				replay, err := execute(binding, command, plan)
				if err != nil || replay.Outcome != identity.CommitOutcomeCommitted || replay.Feature == nil || *replay.Feature != *result.Feature ||
					phase.applied || phase.checked || readSubject() != persisted {
					t.Fatal("exact hold retry did not recover its original receipt without re-execution", err)
				}
				if !release {
					if err := coordinator.ConfirmPrivacyArchiveHoldRelease(ctx, result); err == nil {
						t.Fatal("a placement receipt confirmed release")
					}
					return
				}
				if err := coordinator.ConfirmPrivacyArchiveHoldRelease(ctx, replay); err != nil {
					t.Fatal("exact primary release receipt was not confirmed", err)
				}
				substitute := replay
				substitute.Binding.ActorID = identity.ActorID(target)
				if err := coordinator.ConfirmPrivacyArchiveHoldRelease(ctx, substitute); err == nil {
					t.Fatal("a different human actor could confirm the original release")
				}
				substitute = replay
				substitute.AuditEventID = ""
				if err := coordinator.ConfirmPrivacyArchiveHoldRelease(ctx, substitute); err == nil {
					t.Fatal("a receipt without the protected audit confirmed release")
				}
				reholdBinding, reholdCommand, reholdPlan := prepare(true, before+1)
				placed, err := execute(reholdBinding, reholdCommand, reholdPlan)
				if err != nil || placed.Outcome != identity.CommitOutcomeCommitted {
					t.Fatal("could not establish a newer hold", err)
				}
				if err := coordinator.ConfirmPrivacyArchiveHoldRelease(ctx, replay); err == nil {
					t.Fatal("a real historical release confirmed against a newer hold")
				}
			})
		}
	}
}
