//go:build integration

package impersonationpostgres

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestImpersonationReasonRetentionPreservesSafeProjectionsPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, cfg, requester, reviewer := newM24ServiceFixture(t, ctx, pool)
	history := m24Must((ReasonRetentionMigrationSource{}).Load(ctx))
	for _, migration := range history[1:12] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	// Populate before v13: upgrade must preserve original encrypted custody.
	g := seedReasonRetentionGrant(t, ctx, pool, cfg, 30, "request-admin", "target-user", time.Now().UTC().Truncate(time.Microsecond).Add(-24*time.Hour))
	approval := storageTestApproval(g)
	approval.approver = "approve-admin"
	m24Exec(t, ctx, pool, grantApproveSQL, grantApprovalArgs(g, approval)...)
	m24Exec(t, ctx, pool, history[12].UpSQL())
	cfg.ReasonRetentionPeriod, cfg.ReasonRetentionPolicyVersion = time.Hour, 7
	service := m24Must(NewService(pool, cfg))
	inventory := *service
	inventory.denial, inventory.quorumMode = true, configurableApprovalStorage
	before := m24Must(inventory.readGrantInventory(ctx, g.tenant, "", 100, time.Now().UTC()))
	requestBinding := service.binding(requestAction, identity.CommandID(g.id), g.id, g.tenant, g.requester, g.target)
	requestOp, _ := approvalOperation(requestAction)
	requestReceipt := identity.CommandResult{Binding: requestBinding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "retained-request-audit",
		Feature: &identity.FeatureReceipt{Operation: requestOp, BeforeVersion: 0, AfterVersion: 1}}
	// Project already-validated receipt metadata at the adapter boundary. The
	// original journal's creation/reconciliation is covered by native tests.
	if _, got, err := service.projectRequestGrant(ctx, requester, requestReceipt); err != nil || !reflect.DeepEqual(got, requestReceipt) {
		t.Fatal("original request projection unavailable before erasure", err)
	}
	approvalBinding := service.binding(approveAction, approval.commandID, g.id, g.tenant, approval.approver, g.target)
	approvalOp, _ := approvalOperation(approveAction)
	approvalReceipt := identity.CommandResult{Binding: approvalBinding, Outcome: identity.CommitOutcomeCommitted, AuditEventID: "retained-approval-audit",
		Feature: &identity.FeatureReceipt{Operation: approvalOp, BeforeVersion: 1, AfterVersion: 2}}
	wantApproval, _, err := service.projectApprovalQuorum(ctx, reviewer, approvalReceipt)
	if err != nil {
		t.Fatal("safe historical approval projection unavailable before erasure", err)
	}
	started := time.Now()
	page, err := service.EraseExpiredReasons(ctx, g.tenant, "", 1)
	if err != nil || page.Scanned != 1 || page.Erased != 1 || page.Next != g.id {
		t.Fatal("expired approved grant was not erased", page, err)
	}
	t.Logf("one eligible grant operator roundtrip=%s, including custody opening, native locks, terminal snapshot, marker and two payload writes", time.Since(started))
	if got := m24Must(inventory.readGrantInventory(ctx, g.tenant, "", 100, time.Now().UTC())); !reflect.DeepEqual(got, before) {
		t.Fatal("erasure changed safe inventory or original lineage")
	}
	gotApproval, gotReceipt, err := service.projectApprovalQuorum(ctx, reviewer, approvalReceipt)
	if err != nil || !reflect.DeepEqual(gotApproval, wantApproval) || !reflect.DeepEqual(gotReceipt, approvalReceipt) {
		t.Fatal("erasure changed safe historical approval quorum or its exact receipt", err)
	}
	private, gotReceipt, err := service.projectRequestGrant(ctx, requester, requestReceipt)
	if !errors.Is(err, identity.UnavailableError{}) || !reflect.DeepEqual(private, impersonation.RequestResult{}) || !reflect.DeepEqual(gotReceipt, requestReceipt) {
		t.Fatal("erased full request did not fail closed with original committed receipt", err)
	}
	replayed := m24Must(service.EraseExpiredReasons(ctx, g.tenant, "", 1))
	if replayed.Scanned != 1 || replayed.Erased != 0 || replayed.Next != g.id {
		t.Fatal("erasure retry changed acknowledged progress", replayed)
	}
	if next := m24Must(service.EraseExpiredReasons(ctx, g.tenant, page.Next, 1)); next != (ReasonErasurePage{}) {
		t.Fatal("keyset continuation repeated an examined grant", next)
	}
	var requestBytes, approvalBytes, markers int
	var retainedRevision string
	if err := pool.Raw().QueryRow(ctx, `SELECT octet_length(g.encrypted_payload),octet_length(a.encrypted_payload),
 (SELECT count(*) FROM identity_impersonation.reason_erasures),e.retention_policy_version::text
 FROM identity_impersonation.grants g JOIN identity_impersonation.approvals a USING(tenant_id,grant_id)
 JOIN identity_impersonation.reason_erasures e USING(tenant_id,grant_id)
 WHERE g.tenant_id=$1 AND g.grant_id=$2`, string(g.tenant), string(g.id)).Scan(&requestBytes, &approvalBytes, &markers, &retainedRevision); err != nil || requestBytes != 0 || approvalBytes != 0 || markers != 1 || retainedRevision != "7" {
		t.Fatal("erasure did not atomically remove both envelopes with one original policy marker", err)
	}
}

func TestImpersonationReasonRetentionConservativeDeadlineAndDirectLineagePostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, cfg, _, _ := newM24ServiceFixture(t, ctx, pool)
	for _, migration := range m24Must((ReasonRetentionMigrationSource{}).Load(ctx))[1:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	cfg.ReasonRetentionPeriod, cfg.ReasonRetentionPolicyVersion = time.Hour, 1
	service := m24Must(NewService(pool, cfg))
	now := time.Now().UTC().Truncate(time.Microsecond)
	for index, state := range []string{"live", "within-retention", "later-revoke", "later-child"} {
		at := now.Add(-10 * time.Minute)
		switch state {
		case "within-retention":
			at = now.Add(-30 * time.Minute)
		case "later-revoke":
			at = now.Add(-2 * time.Hour)
		case "later-child":
			at = now.Add(-80 * time.Minute)
		}
		g := seedReasonRetentionGrant(t, ctx, pool, cfg, uint64(300+index), "request-admin", "target-user", at)
		if state == "later-revoke" {
			args := revocationTestArgs(g, 1)
			args[3], args[12] = "approve-admin", now.Add(-30*time.Minute)
			m24Exec(t, ctx, pool, revocationTestInsertSQL, args...)
		}
		if state == "later-child" {
			approval := storageTestApproval(g)
			approval.approver = "approve-admin"
			m24Exec(t, ctx, pool, grantApproveSQL, grantApprovalArgs(g, approval)...)
			active := activationStorageTestRow(t, g, approval)
			active.startedAt, active.expiresAt = at.Add(14*time.Minute), at.Add(24*time.Minute)
			m24Exec(t, ctx, pool, activationInsertSQL, activationInsertArgs(active)...)
		}
		if erased, err := service.eraseExpiredGrantReasons(ctx, g.tenant, g.id); err != nil || erased {
			t.Fatal("live grant or conservative latest expiry/decision did not protect complete reason custody", state, erased, err)
		}
	}
	directConfig := cfg
	directConfig.Policy = m24Must(impersonation.NewPolicyWithoutApproval("m24-direct", 1))
	g := seedReasonRetentionGrant(t, ctx, pool, directConfig, 400, "request-admin", "target-user", now.Add(-24*time.Hour))
	active := activationStorageTestRow(t, g, approvalRecord{})
	active.policy, active.approvalID, active.approver = directConfig.Policy, "", ""
	active.approverVersion, active.approverAuthorityVersion = 0, 0
	active.startedAt, active.expiresAt, active.version = g.requestedAt, g.expiresAt, 1
	active.commandID = identity.CommandID(storageTestGrant(4000).id)
	// Give this retained child a different digest from the later-child fixture.
	active.derivedDigest.Sum[0]++
	m24Exec(t, ctx, pool, directActivationInsertSQL, directActivationInsertArgs(active)...)
	before := m24Must(loadDirectQuorumSnapshot(ctx, pool, g.tenant, g.id, now, directQuorumSnapshotSQL))
	if erased, err := service.eraseExpiredGrantReasons(ctx, g.tenant, g.id); err != nil || !erased {
		t.Fatal("expired reviewer-free reasons did not erase", erased, err)
	}
	after := m24Must(loadDirectQuorumSnapshot(ctx, pool, g.tenant, g.id, now, directQuorumSnapshotSQL))
	if !reflect.DeepEqual(before, after) || after.Status != impersonation.StatusExpired {
		t.Fatal("erasure changed reviewer-free safe quorum lineage")
	}
	retained := m24Must(readDirectActivation(ctx, pool, g.tenant, active.derivedDigest))
	if !sameActiveAuthority(retained, active) {
		t.Fatal("erasure changed reviewer-free admission lineage")
	}
}

func TestImpersonationReasonRetentionHoldsShareNativeRowFencePostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, _, _, _ = newM24ServiceFixture(t, ctx, pool)
	tx := m24Must(pool.Raw().Begin(ctx))
	defer func() { _ = tx.Rollback(ctx) }()
	participants := []string{"approve-admin", "request-admin", "target-user"}
	if held, err := lockReasonErasureHolds(ctx, tx, "m24-tenant", participants); err != nil || held {
		t.Fatal("native unlocked participant fence unavailable", held, err)
	}
	for _, subject := range participants {
		other := m24Must(pool.Raw().Begin(ctx))
		func() {
			defer func() { _ = other.Rollback(ctx) }()
			if _, err := other.Exec(ctx, `SET LOCAL lock_timeout='10ms'`); err != nil {
				t.Fatal(err)
			}
			_, err := other.Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1
 WHERE tenant_id='m24-tenant' AND user_id=$1`, subject)
			var state *pgconn.PgError
			if !errors.As(err, &state) || state.Code != "55P03" {
				t.Fatal("native hold writer did not share cleanup's actual participant lock", subject, err)
			}
		}()
	}
}

func TestImpersonationReasonRetentionInterruptedTransactionResumesPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, cfg, _, _ := newM24ServiceFixture(t, ctx, pool)
	for _, migration := range m24Must((ReasonRetentionMigrationSource{}).Load(ctx))[1:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	cfg.ReasonRetentionPeriod, cfg.ReasonRetentionPolicyVersion = time.Hour, 1
	service := m24Must(NewService(pool, cfg))
	g := seedReasonRetentionGrant(t, ctx, pool, cfg, 500, "request-admin", "target-user", time.Now().UTC().Truncate(time.Microsecond).Add(-24*time.Hour))
	args := revocationTestArgs(g, 1)
	args[3] = "approve-admin"
	m24Exec(t, ctx, pool, revocationTestInsertSQL, args...)
	before := snapshotInventorySearchStorageState(t, ctx, pool)
	// Ordinary late database-write failure after the marker insert must roll
	// back the entire erasure, not strand a partially acknowledged projection.
	m24Exec(t, ctx, pool, `CREATE FUNCTION public.fail_reason_retention_write() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'fixture write unavailable' USING ERRCODE='55000'; END;
 $$;
 CREATE TRIGGER fail_reason_retention_write BEFORE UPDATE ON identity_impersonation.revocations
 FOR EACH ROW EXECUTE FUNCTION public.fail_reason_retention_write()`)
	if page, err := service.EraseExpiredReasons(ctx, g.tenant, "", 1); !errors.Is(err, identity.UnavailableError{}) || page != (ReasonErasurePage{}) {
		t.Fatal("late write failure acknowledged an incomplete erasure", page, err)
	}
	if after := snapshotInventorySearchStorageState(t, ctx, pool); !reflect.DeepEqual(after, before) {
		t.Fatal("late write failure changed original custody or lineage")
	}
	var markers int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_impersonation.reason_erasures`).Scan(&markers); err != nil || markers != 0 {
		t.Fatal("rolled-back erasure left a misleading marker", markers, err)
	}
	m24Exec(t, ctx, pool, `DROP TRIGGER fail_reason_retention_write ON identity_impersonation.revocations;
 DROP FUNCTION public.fail_reason_retention_write()`)
	if page := m24Must(service.EraseExpiredReasons(ctx, g.tenant, "", 1)); page.Scanned != 1 || page.Erased != 1 || page.Next != g.id {
		t.Fatal("retry after late database-write recovery did not complete original erasure", page)
	}
}

func TestImpersonationReasonRetentionLockContentionFailsClosedAndRetriesPostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, cfg, _, _ := newM24ServiceFixture(t, ctx, pool)
	for _, migration := range m24Must((ReasonRetentionMigrationSource{}).Load(ctx))[1:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	cfg.ReasonRetentionPeriod, cfg.ReasonRetentionPolicyVersion = time.Hour, 1
	service := m24Must(NewService(pool, cfg))
	for index, kind := range []string{"native-hold-writer", "native-grant-writer"} {
		t.Run(kind, func(t *testing.T) {
			g := seedReasonRetentionGrant(t, ctx, pool, cfg, uint64(700+index), "request-admin", "target-user", time.Now().UTC().Truncate(time.Microsecond).Add(-24*time.Hour))
			blocker := m24Must(pool.Raw().Begin(ctx))
			defer func() { _ = blocker.Rollback(ctx) }()
			query, args := `SELECT user_id FROM identity.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE`, []any{string(g.tenant), string(g.target)}
			if kind == "native-grant-writer" {
				query, args = `SELECT grant_id FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2 FOR UPDATE`, []any{string(g.tenant), string(g.id)}
			}
			if _, err := blocker.Exec(ctx, query, args...); err != nil {
				t.Fatal("hold legitimate concurrent writer boundary", err)
			}
			bounded, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
			erased, err := service.eraseExpiredGrantReasons(bounded, g.tenant, g.id)
			cancel()
			var technical *pgconn.PgError
			if erased || !errors.Is(err, identity.UnavailableError{}) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &technical) {
				t.Fatal("contended cleanup waited for a native writer, erased custody or exposed SQLSTATE", erased, err)
			}
			var retained int
			if err := pool.Raw().QueryRow(ctx, `SELECT octet_length(encrypted_payload) FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(g.tenant), string(g.id)).Scan(&retained); err != nil || retained == 0 {
				t.Fatal("contended cleanup changed custody", err)
			}
			if err := blocker.Rollback(ctx); err != nil {
				t.Fatal("finish original writer transaction", err)
			}
			if erased, err := service.eraseExpiredGrantReasons(ctx, g.tenant, g.id); err != nil || !erased {
				t.Fatal("cleanup did not resume after legitimate writer released its lock", erased, err)
			}
			if erased, err := service.eraseExpiredGrantReasons(ctx, g.tenant, g.id); err != nil || erased {
				t.Fatal("retry after contended cleanup repeated an acknowledged erasure", erased, err)
			}
		})
	}
}

func TestImpersonationReasonRetentionAllNamedHoldsAndMissingEvidencePostgres(t *testing.T) {
	ctx, pool := newImpersonationStorageDatabase(t)
	_, cfg, _, _ := newM24ServiceFixture(t, ctx, pool)
	for _, migration := range m24Must((ReasonRetentionMigrationSource{}).Load(ctx))[1:] {
		m24Exec(t, ctx, pool, migration.UpSQL())
	}
	cfg.ReasonRetentionPeriod, cfg.ReasonRetentionPolicyVersion = time.Hour, 1
	service := m24Must(NewService(pool, cfg))
	m24Exec(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version,legal_hold) VALUES
 ('m24-tenant','held-requester','active',1,true),('m24-tenant','held-reviewer','active',1,true),
 ('m24-tenant','held-revoker','active',1,true),('m24-tenant','held-denier','active',1,true)`)
	old := time.Now().UTC().Truncate(time.Microsecond).Add(-24 * time.Hour)
	for index, participant := range []string{"requester", "reviewer", "revoker", "denier", "missing"} {
		requester := identity.UserID("request-admin")
		if participant == "requester" {
			requester = "held-requester"
		}
		g := seedReasonRetentionGrant(t, ctx, pool, cfg, uint64(100+index), requester, "target-user", old)
		switch participant {
		case "reviewer":
			approval := storageTestApproval(g)
			approval.approver = "held-reviewer"
			m24Exec(t, ctx, pool, grantApproveSQL, grantApprovalArgs(g, approval)...)
		case "revoker", "missing":
			args := revocationTestArgs(g, 1)
			args[3] = "held-revoker"
			if participant == "missing" {
				args[3] = "absent-revoker"
			}
			m24Exec(t, ctx, pool, revocationTestInsertSQL, args...)
		case "denier":
			binding := service.binding(denyAction, identity.CommandID(storageTestGrant(uint64(200+index)).id), g.id, g.tenant, "held-denier", g.target)
			m24Exec(t, ctx, pool, denialInsertSQL, denialInsertArgs(g, binding, denialIntent{payload: []byte("private-encrypted-denial")}, old.Add(time.Minute))...)
		}
		erased, err := service.eraseExpiredGrantReasons(ctx, g.tenant, g.id)
		if erased || participant != "missing" && err != nil || participant == "missing" && !errors.Is(err, identity.UnavailableError{}) {
			t.Fatal("named participant hold or missing native hold evidence did not protect complete grant custody", participant, erased, err)
		}
		var payload []byte
		if err := pool.Raw().QueryRow(ctx, `SELECT encrypted_payload FROM identity_impersonation.grants WHERE tenant_id=$1 AND grant_id=$2`, string(g.tenant), string(g.id)).Scan(&payload); err != nil || len(payload) == 0 {
			t.Fatal("held or unavailable native evidence lost request custody", participant, err)
		}
	}
	// Hold release is observed by the next sweep, not copied into another hold
	// store. Canonical row locks serialize with the native hold owner.
	m24Exec(t, ctx, pool, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id='m24-tenant' AND user_id='held-reviewer'`)
	if erased, err := service.eraseExpiredGrantReasons(ctx, "m24-tenant", storageTestGrant(101).id); err != nil || !erased {
		t.Fatal("native hold release did not make terminal reason eligible", erased, err)
	}
}

func seedReasonRetentionGrant(t *testing.T, ctx context.Context, pool *database.Pool, cfg Config, number uint64, requester, target identity.UserID, at time.Time) grantRecord {
	t.Helper()
	g := storageTestGrant(number)
	g.tenant, g.requester, g.target, g.requestedAt, g.expiresAt = "m24-tenant", requester, target, at, at.Add(impersonation.ApprovalLifetime)
	request := m24Must(impersonation.NewRequest(impersonation.RequestInput{
		Tenant: g.tenant, Actor: m24Must(impersonation.NewActor(g.tenant, requester)),
		Target: m24Must(impersonation.NewTarget(g.tenant, target, 1)),
		Scope:  m24Must(impersonation.NewScope([]string{"address.read", "profile.read"})),
		Reason: m24Must(impersonation.NewReason("private expired request")), Duration: 10 * time.Minute, Policy: cfg.Policy,
	}))
	g.digest = request.Digest()
	g.payload = m24Must(sealRequest(ctx, cfg.Envelopes, cfg.EnvelopeKey, g.id,
		originalRequest{request: request, requesterAuthorityVersion: 1, requesterUserVersion: 1}))
	query := grantInsertSQL
	if cfg.Policy.AllowsDirectActivation() {
		g.expiresAt = at.Add(request.Duration())
		query = directIntentInsertSQL
	}
	m24Exec(t, ctx, pool, query, grantInsertArgs(g)...)
	return g
}
