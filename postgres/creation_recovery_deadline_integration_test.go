//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
)

func TestCreationRecoveryDeadlinePostgres(t *testing.T) {
	ctx, pool, repository := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE)`); err != nil {
		t.Fatal(err)
	}
	// These participants intentionally cannot prove noncommit. Expiry must not
	// turn their missing evidence into rollback, even after an operator alert.
	registry, err := NewContributorRegistry([]Contributor{repository, &domainAuditPhase{}, &domainLifecyclePhase{}})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := NewCoordinator(pool, registry, CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}})
	if err != nil {
		t.Fatal(err)
	}
	binding := codecBinding()
	binding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	binding.UserID = "creation-deadline-subject"
	command, err := identity.NewUserCreationCommand(identity.CreateUserCommand{Binding: binding, Status: identity.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	record, err := creationAudit(ctx, binding, time.Now().UTC().Truncate(time.Microsecond), "committed")
	if err != nil {
		t.Fatal(err)
	}
	digest, err := AuditBindingDigest(binding, record)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := coordinator.PrepareCommandPlan(binding, command, CommandPlan{Contributors: registry.Descriptors(), Audits: []AuditPlan{{EventType: binding.OperationID, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: 1, RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}, Lifecycle: &LifecyclePlan{EventType: "identity.created.v1", AfterVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	_, reserved, err := coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil || reserved.Outcome != identity.CommitOutcomeInProgress {
		t.Fatal("original creation reservation", err)
	}
	key, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	query := creationRecoveryQuery(binding)
	var alerts []CreationRecoveryAlert
	config := CreationRecoveryDeadlineConfig{MaximumAge: time.Minute, Alert: func(callback context.Context, alert CreationRecoveryAlert) error {
		if _, ok := callback.Deadline(); !ok || alert.CommandID != binding.CommandID || alert.TenantID != binding.TenantID {
			t.Fatal("operator signal lost bounded original correlation")
		}
		// An alert callback must run after recovery releases both historical
		// locks. NOWAIT detects an accidentally retained transaction immediately.
		var locked []byte
		if err := pool.Raw().QueryRow(callback, `SELECT command_id FROM identity.identity_command_id_claims WHERE command_id=$1 FOR UPDATE NOWAIT`, key).Scan(&locked); err != nil {
			t.Fatal("alert invoked under recovery transaction", err)
		}
		alerts = append(alerts, alert)
		return nil
	}}
	owner, err := NewCreationUnitOfWork(coordinator, repository, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1, RecoveryDeadline: &config})
	if err != nil {
		t.Fatal(err)
	}
	// The composition must snapshot the selected policy, not caller mutations.
	config.MaximumAge = time.Hour
	config.Alert = func(context.Context, CreationRecoveryAlert) error {
		t.Fatal("mutable configuration escaped")
		return nil
	}
	got, err := owner.Recover(ctx, query)
	if err != nil || got.Outcome != identity.CommitOutcomeInProgress || len(alerts) != 0 {
		t.Fatal("young pending command incorrectly escalated", err)
	}
	var started time.Time
	if err := pool.Raw().QueryRow(ctx, `UPDATE identity.commands SET created_at=clock_timestamp()-interval '2 minutes' WHERE command_id=$1 RETURNING created_at`, key).Scan(&started); err != nil {
		t.Fatal(err)
	}
	snapshot := func() string {
		t.Helper()
		var row string
		if err := pool.Raw().QueryRow(ctx, `SELECT row_to_json(j)::text FROM identity.commands j WHERE command_id=$1`, key).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	for _, expired := range []bool{false, true} {
		if expired {
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, key); err != nil {
				t.Fatal(err)
			}
		}
		before := snapshot()
		got, err = owner.Recover(ctx, query)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || got.Outcome != identity.CommitOutcomeInProgress || snapshot() != before {
			t.Fatal("overdue recovery guessed an outcome or failed to close", got.Outcome, err)
		}
		alert := alerts[len(alerts)-1]
		if !alert.StartedAt.Equal(started) || !alert.Deadline.Equal(started.Add(time.Minute)) || alert.ObservedAt.Before(alert.Deadline) {
			t.Fatal("lease movement reset original recovery deadline")
		}
	}
	if len(alerts) != 2 {
		t.Fatal("missing operator signal for overdue pending creation")
	}
	for _, invalid := range []CreationRecoveryDeadlineConfig{{}, {MaximumAge: time.Second}, {MaximumAge: time.Nanosecond, Alert: config.Alert}} {
		if candidate, err := NewCreationUnitOfWork(coordinator, repository, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1, RecoveryDeadline: &invalid}); err == nil || candidate != nil {
			t.Fatal("invalid public recovery deadline composition admitted")
		}
	}
	plain, err := NewCreationUnitOfWork(coordinator, repository, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := plain.Recover(ctx, query); err != nil || got.Outcome != identity.CommitOutcomeInProgress || len(alerts) != 2 {
		t.Fatal("optional deadline changed legacy composition", err)
	}
	for _, change := range []func(*identity.RecoveryQuery){
		func(q *identity.RecoveryQuery) { q.TenantID = "foreign" },
		func(q *identity.RecoveryQuery) { q.ActorID = "foreign" },
		func(q *identity.RecoveryQuery) { q.UserID = "foreign" },
	} {
		foreign := query
		change(&foreign)
		got, err := owner.Recover(ctx, foreign)
		if err == nil || got != (identity.CommandResult{}) || len(alerts) != 2 {
			t.Fatal("foreign recovery disclosed a receipt or invoked an alert")
		}
	}
	for _, callback := range []func(context.Context, CreationRecoveryAlert) error{
		func(context.Context, CreationRecoveryAlert) error { return errors.New("private alert failure") },
		func(context.Context, CreationRecoveryAlert) error { panic("private alert failure") },
	} {
		failed, err := NewCreationUnitOfWork(coordinator, repository, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1, RecoveryDeadline: &CreationRecoveryDeadlineConfig{MaximumAge: time.Minute, Alert: callback}})
		if err != nil {
			t.Fatal(err)
		}
		before := snapshot()
		got, err := failed.Recover(ctx, query)
		if err == nil || strings.Contains(err.Error(), "private") || got.Outcome != identity.CommitOutcomeInProgress || snapshot() != before {
			t.Fatal("alert failure changed pending evidence or leaked diagnostics", err)
		}
	}
	// A fresh process/composition derives the same deadline from the retained
	// primary journal; it needs no local attempt count or duplicate alert state.
	restarted, err := NewCreationUnitOfWork(coordinator, repository, CreationUnitOfWorkConfig{RetentionPolicyVersion: 1, RecoveryDeadline: &CreationRecoveryDeadlineConfig{MaximumAge: time.Minute, Alert: func(context.Context, CreationRecoveryAlert) error {
		alerts = append(alerts, CreationRecoveryAlert{})
		return nil
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restarted.Recover(ctx, query); err == nil || got.Outcome != identity.CommitOutcomeInProgress || len(alerts) != 3 {
		t.Fatal("restart lost overdue original creation", err)
	}
	terminalBinding := binding
	terminalBinding.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	terminalBinding.UserID = "creation-deadline-terminal"
	terminal, err := identity.NewUserCreationCommand(identity.CreateUserCommand{Binding: terminalBinding, Status: identity.StatusActive})
	if err != nil {
		t.Fatal(err)
	}
	committed, err := owner.Execute(ctx, terminal)
	if err != nil || committed.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("deadline configuration changed ordinary creation", err)
	}
	terminalKey, _ := base64.RawURLEncoding.DecodeString(string(terminalBinding.CommandID))
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.commands SET created_at=clock_timestamp()-interval '2 minutes' WHERE command_id=$1`, terminalKey); err != nil {
		t.Fatal(err)
	}
	if got, err := owner.Recover(ctx, creationRecoveryQuery(terminalBinding)); err != nil || got != committed || len(alerts) != 3 {
		t.Fatal("old committed creation incorrectly alerted or changed receipt", err)
	}
}
