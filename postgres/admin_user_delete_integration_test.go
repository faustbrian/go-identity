//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"testing"
	"time"

	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorization "github.com/faustbrian/go-authorization/v5"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

const adminDeleteTenant = identity.TenantID("tenant-a")

// adminDeletePolicy allows the deletion action for listed actors on any
// target.
type adminDeletePolicy struct {
	admins map[authorization.SubjectID]bool
	// onDecide runs once, inside the next decision, standing in for a change
	// that commits between the decision and the command.
	onDecide func()
}

func (p *adminDeletePolicy) Decide(_ context.Context, d authorization.DecisionContext) (authorization.Decision, error) {
	if hook := p.onDecide; hook != nil {
		p.onDecide = nil
		hook()
	}
	outcome := authorization.Deny
	if d.Request.Action == authorization.Action(adminUserDeleteAction) && d.Request.Resource.Type == adminUserDeleteResource && d.Request.Tenant == authorization.TenantID(adminDeleteTenant) && p.admins[d.Request.Subject.ID] {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: d.PolicyRevision}, nil
}

// adminDeleteOwnership reports listed users as sole owners and reads through
// the deletion's Work. hold delays every call while the caller holds the
// catalog lock, before it locks or counts any user.
type adminDeleteOwnership struct {
	mu    sync.Mutex
	sole  map[identity.UserID]bool
	fail  error
	hold  time.Duration
	calls int
}

func (o *adminDeleteOwnership) SoleOrganizationOwner(ctx context.Context, w Work, _ identity.TenantID, user identity.UserID) (bool, error) {
	rows, err := w.Query(ctx, `SELECT 1`)
	if err != nil {
		return false, err
	}
	rows.Close()
	o.mu.Lock()
	o.calls++
	hold := o.hold
	o.mu.Unlock()
	time.Sleep(hold)
	return o.sole[user], o.fail
}

// adminDeleteLifecycle keeps every lifecycle record it persists.
type adminDeleteLifecycle struct {
	recoveryLifecyclePhase
	mu      sync.Mutex
	records []StagedLifecycle
}

func (l *adminDeleteLifecycle) PersistLifecycle(ctx context.Context, w Work) error {
	records, err := w.StagedLifecycle()
	if err != nil {
		return err
	}
	l.mu.Lock()
	l.records = append(l.records, records...)
	l.mu.Unlock()
	return l.recoveryLifecyclePhase.PersistLifecycle(ctx, w)
}

type adminDeleteFixture struct {
	ctx       context.Context
	pool      *database.Pool
	service   *AdminUserDeleteService
	policy    *adminDeletePolicy
	lifecycle *adminDeleteLifecycle
	ownership *adminDeleteOwnership
	contracts map[string]StatusConsumerContract
	log       *bytes.Buffer
}

func adminDeleteContracts() map[string]StatusConsumerContract {
	contracts := map[string]StatusConsumerContract{}
	for i, id := range identity.DeletionConsumers() {
		contracts[id] = StatusConsumerContract{Version: 1, Fingerprint: [32]byte{byte(i + 1)}}
	}
	return contracts
}

func newAdminDeleteFixture(t *testing.T) *adminDeleteFixture {
	t.Helper()
	ctx, pool, repository := anonymousKernelDatabase(t)
	privacy := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 150}
	fence := UserAnonymizeFenceMigrationSource{Base: privacy, Version: 151, ValidationVersion: 152}
	deletion := DeletionMigrationSource{Base: fence, Version: 153}
	roles := AdminRoleAssignmentMigrationSource{Base: deletion, Version: 154}
	history, err := (AdminUserDeleteMigrationSource{Base: roles, Version: 155, ValidationVersion: 156}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	platform, err := (PlatformCatalogMigrationSource{Base: MigrationSource{}, Version: 157}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range append(history, platform[len(platform)-1]) {
		if step.Version() >= 150 {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install", step.Name(), err)
			}
		}
	}
	catalog, err := NewPlatformCatalog(pool, PlatformCatalogConfig{GlobalAuthorityID: "deployment-a", MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := platformWork(t, ctx, pool, func(w Work) error { _, err := catalog.InitializePlatformCatalog(ctx, w); return err }); err != nil {
		t.Fatal("initialize", err)
	}
	for user, status := range map[string]string{"operator": "active", "operator-2": "active", "admin-a": "active", "admin-b": "active", "target": "active", "suspended": "suspended", "banned": "banned", "owner": "active", "reader": "active"} {
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,$3,1)`, string(adminDeleteTenant), user, status); err != nil {
			t.Fatal(err)
		}
	}
	for _, user := range []string{"admin-a", "admin-b"} {
		if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,$2,'["platform.administrator"]','[]',now())`, string(adminDeleteTenant), user); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at) VALUES($1,'target','["reader"]','[]',now())`, string(adminDeleteTenant)); err != nil {
		t.Fatal(err)
	}
	receipts := CommandQueryPolicy{Authorization: adminDeleteReceiptPolicy{}, Clock: clock.System{}, PolicyVersion: 9}
	ownership := &adminDeleteOwnership{sole: map[identity.UserID]bool{"owner": true}}
	contracts := adminDeleteContracts()
	log := &bytes.Buffer{}
	policy := &adminDeletePolicy{admins: map[authorization.SubjectID]bool{"operator": true, "operator-2": true, "admin-a": true, "admin-b": true}}
	lifecycle := &adminDeleteLifecycle{}
	service, err := NewAdminUserDeleteService(pool, repository, adminDeleteTenant, AdminUserDeleteServiceConfig{
		Coordinator: CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 5 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &receipts, AdmissionPolicy: &receipts},
		Audit:       &anonymousCreationAuditPhase{}, Lifecycle: lifecycle,
		Policy:    policy,
		Catalog:   catalog,
		Ownership: ownership,
		PolicyID:  "identity-admin", AuditRetentionVersion: 1, RetentionPolicyVersion: 3,
		Reasons:           []identity.PolicyReason{"abuse", "request"},
		ConsumerContracts: contracts,
		KeyAuthority:      [32]byte{7}, Clock: clock.System{}, SecurityLog: slog.New(slog.NewJSONHandler(log, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return &adminDeleteFixture{ctx: ctx, pool: pool, service: service, policy: policy, lifecycle: lifecycle, ownership: ownership, contracts: contracts, log: log}
}

type adminDeleteReceiptPolicy struct{}

func (adminDeleteReceiptPolicy) Decide(_ context.Context, d authzv3.DecisionContext) (authzv3.Decision, error) {
	if d.Request.Action == authzv3.Action(adminUserDeleteAction) && d.Request.Resource.Type == adminUserDeleteResource {
		return authzv3.Decision{Outcome: authzv3.Allow, Revision: d.PolicyRevision}, nil
	}
	return authzv3.Decision{Outcome: authzv3.Deny, Revision: d.PolicyRevision}, nil
}

func (f *adminDeleteFixture) request(t *testing.T, actor, target, key string) identity.AdminUserDeleteRequest {
	t.Helper()
	k, err := identity.NewIdempotencyKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	r := identity.AdminUserDeleteRequest{IdempotencyKey: k, Actor: identity.UserID(actor), Target: identity.UserID(target), Reason: "abuse", RetentionPolicyVersion: 3}
	var version, authority, privacy, hold string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text,authority_version::text,privacy_epoch::text,legal_hold_version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(adminDeleteTenant), target).Scan(&version, &authority, &privacy, &hold); err != nil {
		t.Fatal(err)
	}
	for _, field := range []struct {
		text   string
		target *uint64
	}{{version, &r.ExpectedUserVersion}, {authority, &r.ExpectedAuthorityVersion}, {privacy, &r.ExpectedPrivacyEpoch}, {hold, &r.ExpectedLegalHoldVersion}} {
		value, err := strconv.ParseUint(field.text, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		*field.target = value
	}
	return r
}

func adminDeleteKind(err error) identity.AdminUserDeleteErrorKind {
	var failure identity.AdminUserDeleteError
	if errors.As(err, &failure) {
		return failure.Kind
	}
	return ""
}

// written counts what a deletion of user wrote.
func (f *adminDeleteFixture) written(t *testing.T, user string) (cascades, receipts int, status, disposition string) {
	t.Helper()
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.deletion_cascades WHERE user_id=$1),(SELECT count(*) FROM identity.admin_user_deletions WHERE user_id=$1),
 (SELECT status FROM identity.users WHERE user_id=$1),(SELECT privacy_disposition FROM identity.users WHERE user_id=$1)`, user).Scan(&cascades, &receipts, &status, &disposition); err != nil {
		t.Fatal(err)
	}
	return cascades, receipts, status, disposition
}

func TestAdminUserDeleteAdmitsPendingCascadeAndReplays(t *testing.T) {
	f := newAdminDeleteFixture(t)
	r := f.request(t, "operator", "target", "delete-target")
	got, err := f.service.AdminUserDelete(f.ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Validate(r) != nil || got.LegalHold {
		t.Fatalf("result %+v", got)
	}
	var status, disposition, operation string
	var version, authority, privacy uint64
	var requestKey []byte
	var consumers, assignments int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT u.status,u.privacy_disposition,u.version::text::bigint,u.authority_version::text::bigint,u.privacy_epoch::text::bigint,c.operation,c.request_key,
 (SELECT count(*) FROM identity.deletion_consumers m WHERE m.cascade_id=c.cascade_id AND m.acknowledgement_digest IS NULL),
 (SELECT count(*) FROM identity.user_role_assignments a WHERE a.user_id=u.user_id)
 FROM identity.users u JOIN identity.deletion_cascades c USING(tenant_id,user_id) WHERE u.user_id='target' AND c.cascade_id=$1`, string(got.CascadeID)).Scan(&status, &disposition, &version, &authority, &privacy, &operation, &requestKey, &consumers, &assignments); err != nil {
		t.Fatal(err)
	}
	if status != "suspended" || disposition != "deletion-pending" || version != r.ExpectedUserVersion+1 || authority != r.ExpectedAuthorityVersion+1 || privacy != r.ExpectedPrivacyEpoch+1 ||
		operation != adminUserDeleteAction || requestKey != nil || consumers != len(identity.DeletionConsumers()) || assignments != 0 {
		t.Fatal("pending admission", status, disposition, version, authority, privacy, operation, requestKey, consumers, assignments)
	}
	var prior string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT prior_status FROM identity.admin_user_deletions WHERE cascade_id=$1`, string(got.CascadeID)).Scan(&prior); err != nil || prior != "active" {
		t.Fatal("prior status", prior, err)
	}
	// The lifecycle event carries the cascade the consumers drain.
	if len(f.lifecycle.records) != 1 {
		t.Fatal("lifecycle records", len(f.lifecycle.records))
	}
	if e := f.lifecycle.records[0]; e.CascadeID != got.CascadeID || e.CascadeGeneration != 1 || e.EventType != deletionRequestedEvent || e.CommandID != got.CommandID || e.SubjectID != "target" ||
		e.BeforeVersion != r.ExpectedUserVersion || e.AfterVersion != got.UserVersion {
		t.Fatalf("lifecycle %+v", e)
	}
	// The same key replays the original receipt, even though the target's
	// versions have since moved.
	replay, err := f.service.AdminUserDelete(f.ctx, r)
	if err != nil || replay != got {
		t.Fatal("same-key replay", replay, err)
	}
	// The same key with another reason is not the original command.
	other := r
	other.Reason = "request"
	if _, err := f.service.AdminUserDelete(f.ctx, other); adminDeleteKind(err) != identity.AdminUserDeleteConflict {
		t.Fatal("reason mismatch", err)
	}
	// A fresh command against the deletion-pending target is a conflict.
	again := f.request(t, "operator", "target", "delete-target-again")
	if _, err := f.service.AdminUserDelete(f.ctx, again); adminDeleteKind(err) != identity.AdminUserDeleteConflict {
		t.Fatal("second deletion", err)
	}
	// The existing consumer fence drains the admin cascade unchanged.
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	admission, err := LockDeletionConsumerAdmission(f.ctx, tx, DeletionCascadeScope{TenantID: adminDeleteTenant, UserID: "target", CascadeID: got.CascadeID, Generation: 1},
		DeletionConsumerSelection{ID: "identity/apikey", Contract: f.contracts["identity/apikey"], RetentionPolicyVersion: 3})
	if err != nil || admission.CommandID != got.CommandID || admission.UserVersion != got.UserVersion || admission.Held {
		t.Fatal("consumer admission", admission, err)
	}
}

func TestAdminUserDeleteAdmitsSuspendedAndBannedTargets(t *testing.T) {
	f := newAdminDeleteFixture(t)
	expiry := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status_expires_at=$1 WHERE user_id='suspended'`, expiry); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"suspended", "banned"} {
		if _, err := f.service.AdminUserDelete(f.ctx, f.request(t, "operator", target, "delete-"+target)); err != nil {
			t.Fatal(target, err)
		}
		if cascades, receipts, status, disposition := f.written(t, target); cascades != 1 || receipts != 1 || status != "suspended" || disposition != "deletion-pending" {
			t.Fatal(target, cascades, receipts, status, disposition)
		}
		var prior string
		var expires *time.Time
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT prior_status,prior_status_expires_at FROM identity.admin_user_deletions WHERE user_id=$1`, target).Scan(&prior, &expires); err != nil || prior != target {
			t.Fatal(target, "prior status", prior, err)
		}
		if target == "suspended" && (expires == nil || !expires.Equal(expiry)) || target == "banned" && expires != nil {
			t.Fatal(target, "prior expiry", expires)
		}
	}
}

func TestAdminUserDeleteRefusesBeforeWriting(t *testing.T) {
	f := newAdminDeleteFixture(t)
	moved := f.request(t, "operator", "target", "moved")
	moved.ExpectedUserVersion++
	retention := f.request(t, "operator", "target", "retention")
	retention.RetentionPolicyVersion = 4
	reason := f.request(t, "operator", "target", "reason")
	reason.Reason = "unregistered"
	for name, c := range map[string]struct {
		r    identity.AdminUserDeleteRequest
		kind identity.AdminUserDeleteErrorKind
	}{
		"self":      {f.request(t, "operator", "operator", "self"), identity.AdminUserDeleteSelfTarget},
		"non-admin": {f.request(t, "reader", "target", "reader"), identity.AdminUserDeleteForbidden},
		"moved":     {moved, identity.AdminUserDeleteConflict},
		"retention": {retention, identity.AdminUserDeleteInvalidInput},
		"reason":    {reason, identity.AdminUserDeleteInvalidInput},
	} {
		if _, err := f.service.AdminUserDelete(f.ctx, c.r); adminDeleteKind(err) != c.kind {
			t.Fatal(name, err)
		}
	}
	if cascades, receipts, status, _ := f.written(t, "target"); cascades != 0 || receipts != 0 || status != "active" {
		t.Fatal("refusal wrote", cascades, receipts, status)
	}
	if !bytes.Contains(f.log.Bytes(), []byte(`"reason":"policy"`)) {
		t.Fatal("policy denial not logged")
	}
}

func TestAdminUserDeleteRefusesSoleOwnerAndReplaysIt(t *testing.T) {
	f := newAdminDeleteFixture(t)
	r := f.request(t, "operator", "owner", "owner")
	for range 2 {
		if _, err := f.service.AdminUserDelete(f.ctx, r); adminDeleteKind(err) != identity.AdminUserDeleteSoleOwner {
			t.Fatal("sole owner", err)
		}
	}
	if cascades, receipts, status, _ := f.written(t, "owner"); cascades != 0 || receipts != 0 || status != "active" {
		t.Fatal("sole owner wrote", cascades, receipts, status)
	}
	// The unbounded-ownership refusal has its own journaled kind.
	f.ownership.fail = fmt.Errorf("owner bound: %w", ErrAdminDeleteOwnershipUnbounded)
	unbounded := f.request(t, "operator", "target", "port-unbounded")
	for range 2 {
		if _, err := f.service.AdminUserDelete(f.ctx, unbounded); adminDeleteKind(err) != identity.AdminUserDeleteOwnershipUnbounded {
			t.Fatal("unbounded ownership", err)
		}
	}
	f.ownership.fail = nil
	if _, err := f.service.AdminUserDelete(f.ctx, unbounded); adminDeleteKind(err) != identity.AdminUserDeleteOwnershipUnbounded {
		t.Fatal("unbounded ownership not journaled", err)
	}
	// Any other port Conflict is a journaled Conflict, replayed on the same key.
	f.ownership.fail = identity.ConflictError{}
	bounded := f.request(t, "operator", "target", "port-bound")
	for range 2 {
		if _, err := f.service.AdminUserDelete(f.ctx, bounded); adminDeleteKind(err) != identity.AdminUserDeleteConflict {
			t.Fatal("port refusal", err)
		}
	}
	f.ownership.fail = nil
	if _, err := f.service.AdminUserDelete(f.ctx, bounded); adminDeleteKind(err) != identity.AdminUserDeleteConflict {
		t.Fatal("port refusal not journaled", err)
	}
	// A failing port refuses as an outage; it never skips the check.
	f.ownership.fail = errors.New("organization store down")
	if _, err := f.service.AdminUserDelete(f.ctx, f.request(t, "operator", "target", "port-down")); adminDeleteKind(err) != identity.AdminUserDeleteUnavailable {
		t.Fatal("port outage", err)
	}
	if cascades, _, _, _ := f.written(t, "target"); cascades != 0 {
		t.Fatal("port outage deleted")
	}
}

func TestAdminUserDeleteRefusesLastAdministrator(t *testing.T) {
	f := newAdminDeleteFixture(t)
	if _, err := f.service.AdminUserDelete(f.ctx, f.request(t, "operator", "admin-a", "admin-a")); err != nil {
		t.Fatal("first administrator", err)
	}
	last := f.request(t, "operator", "admin-b", "admin-b")
	for range 2 {
		if _, err := f.service.AdminUserDelete(f.ctx, last); adminDeleteKind(err) != identity.AdminUserDeleteLastAdministrator {
			t.Fatal("last administrator", err)
		}
	}
	if cascades, _, status, _ := f.written(t, "admin-b"); cascades != 0 || status != "active" {
		t.Fatal("last administrator deleted", cascades, status)
	}
}

// Two deletions of the last two administrators, by different actors, race.
// If both counted the other as an active administrator before either
// committed, both would commit. The kernel's per-tenant Work lock and the
// exclusive catalog lock serialize them, so exactly one commits and the
// other, counting after the first commit, is refused.
func TestAdminUserDeleteConcurrentLastAdministratorsCommitOnce(t *testing.T) {
	f := newAdminDeleteFixture(t)
	f.ownership.hold = 300 * time.Millisecond
	// Separate actors, so no shared actor row lock serializes them.
	requests := []identity.AdminUserDeleteRequest{f.request(t, "operator", "admin-a", "race-a"), f.request(t, "operator-2", "admin-b", "race-b")}
	errs := make([]error, len(requests))
	var wg sync.WaitGroup
	for i, r := range requests {
		wg.Go(func() { _, errs[i] = f.service.AdminUserDelete(f.ctx, r) })
	}
	wg.Wait()
	var committed, refused int
	for _, err := range errs {
		switch {
		case err == nil:
			committed++
		case adminDeleteKind(err) == identity.AdminUserDeleteLastAdministrator:
			refused++
		default:
			t.Fatal("unexpected", err)
		}
	}
	var remaining int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.users WHERE user_id IN ('admin-a','admin-b') AND status='active'`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if committed != 1 || refused != 1 || remaining != 1 {
		t.Fatal("race", committed, refused, remaining)
	}
}

func TestAdminUserDeleteWithAdmissionJournalsSessionRefusal(t *testing.T) {
	f := newAdminDeleteFixture(t)
	r := f.request(t, "operator", "target", "session")
	refuse := func(context.Context, Work, identity.AdminUserDeleteRequest) error { return identity.ForbiddenError{} }
	for range 2 {
		if _, err := f.service.AdminUserDeleteWithAdmission(f.ctx, r, refuse); adminDeleteKind(err) != identity.AdminUserDeleteUnauthenticated {
			t.Fatal("session refusal", err)
		}
	}
	allow := func(ctx context.Context, w Work, got identity.AdminUserDeleteRequest) error {
		if got.Target != "target" {
			return identity.ForbiddenError{}
		}
		rows, err := w.Query(ctx, `SELECT 1`)
		if err == nil {
			rows.Close()
		}
		return err
	}
	if _, err := f.service.AdminUserDeleteWithAdmission(f.ctx, f.request(t, "operator", "target", "session-ok"), allow); err != nil {
		t.Fatal("admitted", err)
	}
}

// The relaxed request_key rule holds only for the admin operation: a
// self-service row without a request key, or an admin row with one, is
// refused. Row checks run before the journal foreign key.
func TestAdminUserDeleteMigrationScopesNullableRequestKey(t *testing.T) {
	f := newAdminDeleteFixture(t)
	got, err := f.service.AdminUserDelete(f.ctx, f.request(t, "operator", "target", "check"))
	if err != nil {
		t.Fatal(err)
	}
	for name, update := range map[string]string{
		"self-service without request key": `UPDATE identity.deletion_cascades SET operation='identity.deletion.confirm' WHERE cascade_id=$1`,
		"admin with request key":           `UPDATE identity.deletion_cascades SET request_key=command_key WHERE cascade_id=$1`,
	} {
		_, err := f.pool.Raw().Exec(f.ctx, update, string(got.CascadeID))
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != "deletion_cascades_request_key_scope_check" {
			t.Fatal(name, err)
		}
	}
	var valid int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM pg_constraint WHERE conrelid='identity.deletion_cascades'::regclass AND conname IN ('deletion_cascades_operation_check','deletion_cascades_request_key_scope_check') AND convalidated`).Scan(&valid); err != nil || valid != 2 {
		t.Fatal("constraints not validated", valid, err)
	}
}

func TestNewAdminUserDeleteServiceRequiresOwnershipPort(t *testing.T) {
	f := newAdminDeleteFixture(t)
	config := f.service.config
	config.ConsumerContracts = adminDeleteContracts()
	config.Ownership = nil
	if _, err := NewAdminUserDeleteService(f.pool, f.service.domain, adminDeleteTenant, config); err == nil {
		t.Fatal("composed without the ownership port")
	}
	config.Ownership = f.ownership
	if _, err := NewAdminUserDeleteService(f.pool, f.service.domain, adminDeleteTenant, config); err != nil {
		t.Fatal(err)
	}
}

// A suspended administrator holding the role is not counted, and deleting one
// is not guarded: only an active holder can be the last administrator. With
// no active holder left at all, a guard applied to every holder would refuse
// the suspended one.
func TestAdminUserDeleteGuardsOnlyActiveHolders(t *testing.T) {
	f := newAdminDeleteFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='suspended' WHERE user_id IN ('admin-a','admin-b')`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.AdminUserDelete(f.ctx, f.request(t, "operator", "admin-b", "suspended-holder")); err != nil {
		t.Fatal("suspended holder", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status='active' WHERE user_id='admin-a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.AdminUserDelete(f.ctx, f.request(t, "operator", "admin-a", "last-active")); adminDeleteKind(err) != identity.AdminUserDeleteLastAdministrator {
		t.Fatal("last active holder", err)
	}
}

// An active target's receipt records no prior expiry, even with a stale one
// stored on the user.
func TestAdminUserDeleteRecordsNoExpiryForActiveTarget(t *testing.T) {
	f := newAdminDeleteFixture(t)
	if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status_expires_at=now()-interval '1 day' WHERE user_id='target'`); err != nil {
		t.Fatal(err)
	}
	got, err := f.service.AdminUserDelete(f.ctx, f.request(t, "operator", "target", "stale-expiry"))
	if err != nil {
		t.Fatal(err)
	}
	var prior string
	var expires *time.Time
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT prior_status,prior_status_expires_at FROM identity.admin_user_deletions WHERE cascade_id=$1`, string(got.CascadeID)).Scan(&prior, &expires); err != nil || prior != "active" || expires != nil {
		t.Fatal("active prior status", prior, expires, err)
	}
}

// An authority change to the actor that commits after the policy decision is
// a conflict, not a stale admission.
func TestAdminUserDeleteConflictsWhenActorAuthorityMovesAfterDecision(t *testing.T) {
	f := newAdminDeleteFixture(t)
	f.policy.onDecide = func() {
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET authority_version=authority_version+1 WHERE user_id='operator'`); err != nil {
			t.Error(err)
		}
	}
	if _, err := f.service.AdminUserDelete(f.ctx, f.request(t, "operator", "target", "demoted")); adminDeleteKind(err) != identity.AdminUserDeleteConflict {
		t.Fatal("demoted actor", err)
	}
	if cascades, _, status, _ := f.written(t, "target"); cascades != 0 || status != "active" {
		t.Fatal("demoted actor deleted", cascades, status)
	}
}

// A catalog revision that moves past the decided one is a conflict.
func TestAdminUserDeleteConflictsWhenCatalogRevisionMoves(t *testing.T) {
	f := newAdminDeleteFixture(t)
	f.policy.onDecide = func() {
		tx, err := f.pool.Raw().Begin(f.ctx)
		if err != nil {
			t.Error(err)
			return
		}
		advancePlatformRevision(t, f.ctx, tx, 2)
		if err := tx.Commit(f.ctx); err != nil {
			t.Error(err)
		}
	}
	if _, err := f.service.AdminUserDelete(f.ctx, f.request(t, "operator", "target", "catalog-moved")); adminDeleteKind(err) != identity.AdminUserDeleteConflict {
		t.Fatal("catalog moved", err)
	}
	if cascades, _, status, _ := f.written(t, "target"); cascades != 0 || status != "active" {
		t.Fatal("catalog moved deleted", cascades, status)
	}
}

// A concurrent suspend of the other administrator, uncommitted when the
// deletion counts holders, blocks the count until it commits; the deletion
// then sees it and refuses. Counting from a snapshot without the holder lock
// would see the other administrator still active and delete the last one.
func TestAdminUserDeleteWaitsForConcurrentSuspendOfOtherAdministrator(t *testing.T) {
	f := newAdminDeleteFixture(t)
	tx, err := f.pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if _, err := tx.Exec(f.ctx, `UPDATE identity.users SET status='suspended',version=version+1 WHERE user_id='admin-b'`); err != nil {
		t.Fatal(err)
	}
	r := f.request(t, "operator", "admin-a", "during-suspend")
	done := make(chan error, 1)
	go func() {
		_, err := f.service.AdminUserDelete(f.ctx, r)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatal("deletion did not wait for the concurrent suspend", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; adminDeleteKind(err) != identity.AdminUserDeleteLastAdministrator {
		t.Fatal("deletion after suspend", err)
	}
	if cascades, _, status, _ := f.written(t, "admin-a"); cascades != 0 || status != "active" {
		t.Fatal("last administrator deleted", cascades, status)
	}
}
