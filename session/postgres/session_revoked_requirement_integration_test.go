//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// sessionRevokedProbe opens a genuine Work only to evaluate the revocation
// proof, then aborts.
type sessionRevokedProbe struct {
	repository *Repository
	command    identity.Command
	op         identity.FeatureOperation
	tenant     identity.TenantID
	user       identity.UserID
	session    string
	observed   error
	reached    bool
}

func (*sessionRevokedProbe) Descriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "fixture/postgres", ContractID: "fixture.session-revoked-probe", Version: 1}
}
func (p *sessionRevokedProbe) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{p.op}
}
func (p *sessionRevokedProbe) ValidateFeatureCommand(c identity.Command, _ kernel.CommandPlan) error {
	if c != p.command {
		return session.ErrInvalidSessionCommand
	}
	return nil
}
func (p *sessionRevokedProbe) ApplyFeature(ctx context.Context, w kernel.Work, _ identity.Command) (identity.FeatureReceipt, error) {
	p.reached = true
	p.observed = p.repository.RequireSessionRevoked(ctx, w, p, p.tenant, p.user, p.session)
	return identity.FeatureReceipt{}, identity.UnavailableError{}
}
func (*sessionRevokedProbe) RecoverParticipant(context.Context, kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	return kernel.RecoveryUnknown, identity.UnavailableError{}
}

func requireSessionRevokedInWork(t *testing.T, ctx context.Context, pool *database.Pool, c IssueExecutorConfig, workTenant identity.TenantID, s session.SessionSpec, user identity.UserID) error {
	t.Helper()
	repository, err := NewRepository(pool, c.Repository)
	if err != nil {
		t.Fatal("probe step 1", err)
	}
	op := identity.FeatureOperation{Owner: "fixture", OperationID: "fixture.session.revoked-probe", SchemaID: "fixture.session.revoked-probe.v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	b := revokeBinding()
	b.CommandID, _ = identity.NewCommandID()
	b.TenantID, b.UserID, b.ActorID, b.RecordID = workTenant, s.UserID, identity.ActorID(s.UserID), s.SessionID
	b.OperationID, b.SchemaID, b.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: []identity.FeatureField{{Name: "fixture.probe", Value: identity.FeatureValue{Kind: identity.FeatureBool, Bool: true}}}})
	if err != nil {
		t.Fatal("probe step 2", err)
	}
	p := &sessionRevokedProbe{repository: repository, command: command, op: op, tenant: s.TenantID, user: user, session: s.SessionID}
	domain, _ := kernel.NewRepository(pool, kernel.Config{MaximumDuration: time.Second})
	a, _ := auditpg.NewIdentityContributor(auditpg.Config{})
	l, _ := lifecyclepg.NewContributor()
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{domain, a, l, p})
	if err != nil {
		t.Fatal("probe step 3", err)
	}
	configuration := c.Coordinator
	query := kernel.CommandQueryPolicy{Authorization: c.Authorization, Clock: c.Clock, PolicyVersion: c.PolicyVersion}
	configuration.QueryPolicy, configuration.AdmissionPolicy = &query, &query
	coordinator, err := kernel.NewCoordinator(pool, registry, configuration)
	if err != nil {
		t.Fatal("probe step 4", err)
	}
	plan := oidcOwnerTestPlan(t, coordinator, registry, p.Descriptor(), command, "identity.session_test.revoked_probe", "session.revoked_probe.v1", 0)
	reservation, _, err := coordinator.ReserveCommand(ctx, b, command, plan)
	if err != nil {
		t.Fatal("probe step 5", err)
	}
	w, err := coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal("probe step 6", err)
	}
	_, _ = coordinator.ApplyFeature(ctx, w, command)
	_, _ = coordinator.Abort(w, identity.UnavailableError{})
	if !p.reached {
		t.Fatal("the probe Work never reached the proof")
	}
	return p.observed
}

// The proof accepts exactly a durably revoked session of that user, whatever
// revoked it, and the final-revocation trigger keeps it from being undone.
func testSessionRevokedRequirement(t *testing.T, ctx context.Context, pool *database.Pool, c IssueExecutorConfig, executor *IssueExecutor, issue func(*testing.T, string) session.Session) {
	t.Helper()
	history, err := (SessionRevocationFinalMigrationSource{Schema: c.Repository.Schema, Version: 110}).Load(ctx)
	if err != nil {
		t.Fatal("probe step 7", err)
	}
	for _, step := range history {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("install final session revocation", err)
		}
	}
	// The trigger is test-owned in the shared fixture database: later
	// subtests of the same run restore revoked sessions on purpose, so it is
	// removed again when this proof ends.
	installed := pgx.Identifier{c.Repository.Schema}.Sanitize()
	defer func() {
		if _, err := pool.Raw().Exec(ctx, `DROP TRIGGER keep_session_revocation_final ON `+installed+`.sessions;
DROP FUNCTION `+installed+`.keep_session_revocation_final()`); err != nil {
			t.Error("remove the test-owned final session revocation trigger", err)
		}
	}()
	active, err := issue(t, "").Bindings()
	if err != nil {
		t.Fatal("probe step 8", err)
	}
	var forbidden identity.ForbiddenError
	if err := requireSessionRevokedInWork(t, ctx, pool, c, active.TenantID, active, active.UserID); !errors.As(err, &forbidden) {
		t.Fatal("an active session passed the revocation proof", err)
	}
	// Any revocation counts: mark the row revoked as a set or family
	// revocation does, by state alone.
	if _, err := pool.Raw().Exec(ctx, `UPDATE `+executor.native.schema+`.sessions SET state='revoked' WHERE tenant_id=$1 AND session_id=$2`, string(active.TenantID), active.SessionID); err != nil {
		t.Fatal("probe step 9", err)
	}
	if err := requireSessionRevokedInWork(t, ctx, pool, c, active.TenantID, active, active.UserID); err != nil {
		t.Fatal("a revoked session failed the revocation proof", err)
	}
	if err := requireSessionRevokedInWork(t, ctx, pool, c, active.TenantID, active, "another-user"); !errors.As(err, &forbidden) {
		t.Fatal("another user's view of the session passed the proof", err)
	}
	if err := requireSessionRevokedInWork(t, ctx, pool, c, "another-tenant", active, active.UserID); !errors.Is(err, session.ErrInvalidSessionCommand) {
		t.Fatal("a Work of another tenant evaluated the proof", err)
	}
	missing := active
	missing.SessionID = "purged-session"
	if err := requireSessionRevokedInWork(t, ctx, pool, c, active.TenantID, missing, active.UserID); !errors.As(err, &forbidden) {
		t.Fatal("a missing session passed the revocation proof", err)
	}
	var refused *pgconn.PgError
	if _, err := pool.Raw().Exec(ctx, `UPDATE `+executor.native.schema+`.sessions SET state='active' WHERE tenant_id=$1 AND session_id=$2`, string(active.TenantID), active.SessionID); !errors.As(err, &refused) || refused.Code != "23514" {
		t.Fatal("a revoked session became active again, or was refused for another reason", err)
	}
}
