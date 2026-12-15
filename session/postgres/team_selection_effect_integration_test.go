//go:build integration

package postgres

import (
	"bytes"
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
)

// The organization participant is an explicit seam, not a membership-policy
// implementation or external driver. Ordinary native issuance, the coordinator,
// session preference persistence and protected audit/outbox are genuine.
type teamSelectionOwnerPhase struct {
	effect             *TeamSelectionEffect
	command            identity.Command
	schema             string
	finalDenied        bool
	applied            bool
	checked            bool
	provisionalVisible bool
}

type teamSelectionFixtureAttempt struct {
	expectedVersion uint64
	clear           bool
	finalDenied     bool
}

func (*teamSelectionOwnerPhase) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1}
}

func (*teamSelectionOwnerPhase) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{session.TeamSelectionOperation()}
}

func (p *teamSelectionOwnerPhase) ValidateFeatureCommand(command identity.Command, _ kernel.CommandPlan) error {
	if command != p.command {
		return session.ErrInvalidSessionCommand
	}
	return nil
}

func (p *teamSelectionOwnerPhase) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	receipt, err := p.effect.Apply(ctx, w, p, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	p.applied = true
	feature, _ := command.Feature()
	mapped, _, expectedVersion, err := TeamSelectionFromFields(feature.Binding, feature.Fields)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	intent, _ := mapped.Bindings()
	selected := intent.Selection
	var organization, team any
	if selected.TeamID != "" {
		organization, team = selected.OrganizationID, selected.TeamID
	}
	rows, err := w.Query(ctx, `SELECT session_version=$3::numeric AND preference_version=$4::numeric
 AND organization_id IS NOT DISTINCT FROM $5::text AND team_id IS NOT DISTINCT FROM $6::text
 FROM `+p.schema+`.team_selections WHERE tenant_id=$1 AND session_id=$2`,
		string(selected.TenantID), selected.SessionID, strconv.FormatUint(uint64(selected.SessionVersion), 10),
		strconv.FormatUint(expectedVersion+1, 10), organization, team)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	defer rows.Close()
	if rows.Next() {
		if err := rows.Scan(&p.provisionalVisible); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if err := rows.Err(); err != nil {
		return identity.FeatureReceipt{}, err
	}
	return receipt, nil
}

func (p *teamSelectionOwnerPhase) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if err := p.effect.Check(ctx, w, p, command); err != nil {
		return err
	}
	p.checked = true
	if p.finalDenied {
		return identity.ForbiddenError{}
	}
	return nil
}

func (*teamSelectionOwnerPhase) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	// This fixture proves live Work only; it must not fabricate a recovery vote.
	return kernel.RecoveryUnknown, identity.UnavailableError{}
}

func testTeamSelectionEffect(t *testing.T, ctx context.Context, pool *database.Pool, config IssueExecutorConfig, issue func(*testing.T, string) session.Session) {
	t.Helper()
	history, err := (TeamSelectionMigrationSource{Schema: config.Repository.Schema, Version: 160}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install preference storage after ordinary session issuance", err)
		}
	}
	effect, err := NewTeamSelectionEffect(config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	native, err := NewRepository(pool, config.Repository)
	if err != nil {
		t.Fatal(err)
	}
	schema := pgx.Identifier{config.Repository.Schema}.Sanitize()
	for _, mode := range []string{"select-clear-retained-revision", "stale-preference-cas", "final-denial-insert", "final-denial-update", "expired-original-deadline"} {
		t.Run(mode, func(t *testing.T) {
			source := issue(t, "")
			spec, err := source.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			sibling := issue(t, spec.FamilyID)
			siblingSpec, err := sibling.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			originalRows := func() string {
				t.Helper()
				var snapshot string
				if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_object(
 'sessions',(SELECT jsonb_agg(to_jsonb(s) ORDER BY session_id) FROM `+schema+`.sessions s
 WHERE tenant_id=$1 AND session_id IN ($2,$3)),
 'family',(SELECT to_jsonb(f) FROM `+schema+`.families f WHERE tenant_id=$1 AND family_id=$4))::text`,
					string(spec.TenantID), spec.SessionID, siblingSpec.SessionID, spec.FamilyID).Scan(&snapshot); err != nil {
					t.Fatal(err)
				}
				return snapshot
			}
			preferences := func() string {
				t.Helper()
				var snapshot string
				if err := pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(p) ORDER BY session_id),'[]'::jsonb)::text
 FROM `+schema+`.team_selections p WHERE tenant_id=$1 AND session_id IN ($2,$3)`,
					string(spec.TenantID), spec.SessionID, siblingSpec.SessionID).Scan(&snapshot); err != nil {
					t.Fatal(err)
				}
				return snapshot
			}
			wantOriginalRows := originalRows()
			if preferences() != "[]" {
				t.Fatal("ordinary issuance manufactured a team preference")
			}
			assertOriginalReadback := func() {
				t.Helper()
				if originalRows() != wantOriginalRows {
					t.Fatal("team selection changed original session, digest, family or sibling rows")
				}
				for _, original := range []session.Session{source, sibling} {
					x, err := original.Bindings()
					if err != nil {
						t.Fatal(err)
					}
					want, _, err := encodeRecord(original)
					if err != nil {
						t.Fatal(err)
					}
					byID, err := native.Get(ctx, x.TenantID, x.SessionID)
					if err != nil {
						t.Fatal("original session readback", err)
					}
					byDigest, err := native.Lookup(ctx, x.TenantID, x.Lookup)
					if err != nil {
						t.Fatal("original bearer digest readback", err)
					}
					for _, stored := range []StoredSession{byID, byDigest} {
						got, _, err := encodeRecord(stored.Session)
						if err != nil || !bytes.Equal(got, want) || stored.Revoked || stored.FamilyRevoked || stored.CurrentFamilyVersion != x.FamilyVersion {
							t.Fatal("team preference changed original authentication, authority, lifetime, CSRF or family state", err)
						}
					}
				}
				var siblingPreferences int
				if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM `+schema+`.team_selections WHERE tenant_id=$1 AND session_id=$2`,
					string(siblingSpec.TenantID), siblingSpec.SessionID).Scan(&siblingPreferences); err != nil || siblingPreferences != 0 {
					t.Fatal("selection touched sibling preference", err)
				}
			}
			until := time.Now().UTC().Add(19 * time.Second).Truncate(time.Microsecond)
			if mode == "expired-original-deadline" {
				until = spec.LastActivityAt.Add(time.Microsecond).UTC().Truncate(time.Microsecond)
				var databaseNow time.Time
				if err := pool.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&databaseNow); err != nil {
					t.Fatal(err)
				}
				if !databaseNow.After(until) {
					t.Fatal("original exclusive admission deadline has not expired")
				}
				if _, err := source.Lifetime(databaseNow); err != nil {
					t.Fatal("deadline fixture must retain an otherwise live original session", err)
				}
			}
			run := func(attempt teamSelectionFixtureAttempt) (identity.CommandResult, *teamSelectionOwnerPhase, error) {
				t.Helper()
				selection := session.ActiveTeamSelection{
					TenantID: spec.TenantID, SessionID: spec.SessionID, SessionVersion: session.SessionVersion(spec.Version),
					OrganizationID: "selected-org", TeamID: "selected-team",
				}
				if attempt.clear {
					selection.OrganizationID, selection.TeamID = "", ""
				}
				return executeTeamSelectionFixture(t, ctx, pool, config, effect, source, selection, until, attempt.expectedVersion, attempt.finalDenied)
			}
			assertCommitted := func(result identity.CommandResult, phase *teamSelectionOwnerPhase, err error, attempt teamSelectionFixtureAttempt) {
				t.Helper()
				if err != nil || result.Outcome != identity.CommitOutcomeCommitted || !phase.applied || !phase.checked || !phase.provisionalVisible {
					t.Fatal("exact preference Work did not commit", err, result.Outcome)
				}
				var version, sessionVersion, organization, team string
				if err := pool.Raw().QueryRow(ctx, `SELECT preference_version::text,session_version::text,COALESCE(organization_id,''),COALESCE(team_id,'')
 FROM `+schema+`.team_selections WHERE tenant_id=$1 AND session_id=$2`,
					string(spec.TenantID), spec.SessionID).Scan(&version, &sessionVersion, &organization, &team); err != nil || version != strconv.FormatUint(attempt.expectedVersion+1, 10) || sessionVersion != strconv.FormatUint(spec.Version, 10) {
					t.Fatal("preference row lost its independent retained revision or exact original generation", err)
				}
				if attempt.clear && (organization != "" || team != "") || !attempt.clear && (organization != "selected-org" || team != "selected-team") {
					t.Fatal("preference dimensions did not preserve select or explicit none")
				}
				assertTeamSelectionFixtureEffects(t, ctx, pool, result.Binding, attempt.expectedVersion, true)
				assertOriginalReadback()
			}
			if mode == "select-clear-retained-revision" {
				selectTeam := teamSelectionFixtureAttempt{expectedVersion: 0}
				result, phase, err := run(selectTeam)
				assertCommitted(result, phase, err, selectTeam)
				clearTeam := teamSelectionFixtureAttempt{expectedVersion: 1, clear: true}
				result, phase, err = run(clearTeam)
				assertCommitted(result, phase, err, clearTeam)
				return
			}
			expectedVersion := uint64(0)
			if mode == "stale-preference-cas" || mode == "final-denial-update" {
				selectTeam := teamSelectionFixtureAttempt{expectedVersion: 0}
				result, phase, err := run(selectTeam)
				assertCommitted(result, phase, err, selectTeam)
				if mode == "final-denial-update" {
					expectedVersion = 1
				}
			}
			wantPreferences := preferences()
			finalDenied := mode == "final-denial-insert" || mode == "final-denial-update"
			result, phase, err := run(teamSelectionFixtureAttempt{expectedVersion: expectedVersion, clear: mode == "final-denial-update", finalDenied: finalDenied})
			if err == nil || result.Outcome == identity.CommitOutcomeCommitted || preferences() != wantPreferences {
				t.Fatal("unsuccessful preference operation leaked provisional sidecar state", err, result.Outcome)
			}
			if finalDenied {
				if !phase.applied || !phase.checked || !phase.provisionalVisible {
					t.Fatal("rollback fixture did not reach final denial after the genuine provisional write")
				}
			} else if phase.applied || phase.checked || phase.provisionalVisible {
				t.Fatal("stale preference or expired original deadline reached a successful write")
			}
			feature, _ := phase.command.Feature()
			assertTeamSelectionFixtureEffects(t, ctx, pool, feature.Binding, expectedVersion, false)
			assertOriginalReadback()
		})
	}
}

func executeTeamSelectionFixture(t *testing.T, ctx context.Context, pool *database.Pool, config IssueExecutorConfig, effect *TeamSelectionEffect, source session.Session, selection session.ActiveTeamSelection, until time.Time, expectedVersion uint64, finalDenied bool) (identity.CommandResult, *teamSelectionOwnerPhase, error) {
	t.Helper()
	spec, err := source.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	binding := revokeBinding()
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.TenantID, binding.UserID, binding.ActorID, binding.RecordID = spec.TenantID, spec.UserID, identity.ActorID(spec.UserID), spec.SessionID
	op := session.TeamSelectionOperation()
	binding.OperationID, binding.SchemaID, binding.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	native, err := session.NewTeamSelectionCommand(binding, source, selection)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := TeamSelectionFields(native, until, expectedVersion)
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: op, Fields: fields})
	if err != nil {
		t.Fatal(err)
	}
	phase := &teamSelectionOwnerPhase{effect: effect, command: command, schema: pgx.Identifier{config.Repository.Schema}.Sanitize(), finalDenied: finalDenied}
	domain, err := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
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
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, auditing, lifecycle, phase})
	if err != nil {
		t.Fatal(err)
	}
	coordinatorConfig := config.Coordinator
	query := kernel.CommandQueryPolicy{Authorization: config.Authorization, Clock: config.Clock, PolicyVersion: config.PolicyVersion}
	coordinatorConfig.QueryPolicy, coordinatorConfig.AdmissionPolicy = &query, &query
	coordinator, err := kernel.NewCoordinator(pool, registry, coordinatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := builder.Build(audit.RecordInput{
		OccurredAt: time.Now().UTC(), Action: op.OperationID, Outcome: audit.OutcomeSucceeded,
		Actor:   audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)},
		Subject: audit.SubjectInput{Type: "session", ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)},
		Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{
			"command.id": string(binding.CommandID), "aggregate.type": "session", "aggregate.id": binding.RecordID,
			"aggregate.before_version": strconv.FormatUint(expectedVersion, 10),
			"aggregate.after_version":  strconv.FormatUint(expectedVersion+1, 10), "retention.class": "protected",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, op, "session", seed)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, command, kernel.CommandPlan{
		Contributors: registry.Descriptors(), SubjectType: "session",
		Feature:   &kernel.FeatureRegistration{Contributor: phase.Descriptor(), Operation: op},
		Lifecycle: &kernel.LifecyclePlan{EventType: "session.team_selection_changed.v1", BeforeVersion: expectedVersion, AfterVersion: expectedVersion + 1},
		Audits: []kernel.AuditPlan{{EventType: op.OperationID, SchemaVersion: 1, Required: true, RequiredRecordCount: 1,
			MaxRecordBytes: 16384, MaxAggregateBytes: 16384, RetentionPolicyVersion: 1, RetentionClass: "protected", BindingDigest: digest}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reservation, _, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	work, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	defer coordinator.Abort(work, identity.UnavailableError{})
	provisional, err := coordinator.ApplyFeature(ctx, work, command)
	if err != nil {
		result, err := coordinator.Abort(work, err)
		return result, phase, err
	}
	result, err := coordinator.Commit(work, provisional)
	return result, phase, err
}

func assertTeamSelectionFixtureEffects(t *testing.T, ctx context.Context, pool *database.Pool, binding identity.CommandBinding, before uint64, committed bool) {
	t.Helper()
	var audits, events int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.identity_command_bindings b JOIN audit.records r ON r.record_id=b.event_id WHERE b.command_id=$1 AND r.outcome=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`,
		mustCommandBytes(t, binding.CommandID), int64(audit.OutcomeSucceeded)).Scan(&audits, &events); err != nil {
		t.Fatal(err)
	}
	want := 0
	if committed {
		want = 1
	}
	if audits != want || events != want {
		t.Fatal("preference command did not atomically retain protected audit and lifecycle", audits, events)
	}
	if !committed {
		return
	}
	var topic, event, subject, subjectID, beforeVersion, afterVersion string
	if err := pool.Raw().QueryRow(ctx, `SELECT m.topic,
 convert_from(m.payload,'UTF8')::jsonb->>'event_type',
 convert_from(m.payload,'UTF8')::jsonb->>'subject_type',
 convert_from(m.payload,'UTF8')::jsonb->>'subject_id',
 convert_from(m.payload,'UTF8')::jsonb->>'before_version',
 convert_from(m.payload,'UTF8')::jsonb->>'after_version'
 FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id
 WHERE b.tenant_id=$1 AND b.command_id=$2 AND b.event_index=0`,
		string(binding.TenantID), mustCommandBytes(t, binding.CommandID)).Scan(&topic, &event, &subject, &subjectID, &beforeVersion, &afterVersion); err != nil ||
		topic != "session.team_selection_changed.v1" || event != topic || subject != "session" || subjectID != binding.RecordID ||
		beforeVersion != strconv.FormatUint(before, 10) || afterVersion != strconv.FormatUint(before+1, 10) {
		t.Fatal("lifecycle did not retain the selected session and independent preference revision", err)
	}
}
