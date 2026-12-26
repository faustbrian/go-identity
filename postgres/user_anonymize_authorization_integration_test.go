//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	authzv3 "github.com/faustbrian/go-authorization/v3"
	authorityv3 "github.com/faustbrian/go-authorization/v3/postgres"
	authority "github.com/faustbrian/go-authorization/v5/postgres"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestUserAnonymizeAuthorizationNative(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, proveUserAnonymizeAuthorization)
}

// proveUserAnonymizeAuthorization erases the admitted target's role
// assignment, its own role-set evidence and its authority epochs in every
// namespace of the tenant, records both authorization acknowledgements and
// applies them to the identity owner. A hold stops the first erasure; other
// subjects, tenants and the target's actor-only evidence stay.
func proveUserAnonymizeAuthorization(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID, CascadeID: result.UserAnonymize.CascadeID, Generation: 1}
	if err := RequireUserAnonymizeAuthorizationStorage(ctx, pool, true); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("authorization storage readiness passed before installation", err)
	}
	installUserAnonymizeAuthorizationHistory(t, ctx, pool)
	if err := RequireUserAnonymizeAuthorizationStorage(ctx, pool, true); err != nil {
		t.Fatal("installed authorization storage did not pass readiness", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_role_assignments(tenant_id,user_id,role_ids,statement_ids,updated_at)
 VALUES('test-tenant','target-user','["reader"]','[]',now()),('test-tenant','test-admin','["platform.administrator"]','[]',now());
INSERT INTO identity.user_role_assignment_updates(command_id,tenant_id,user_id,actor_id,authority_version,role_ids,statement_ids,committed_at) VALUES
 ('BQUFBQUFBQUFBQUFBQUFBQ','test-tenant','target-user','test-admin',2,'["reader"]','[]',now()),
 ('BgYGBgYGBgYGBgYGBgYGBg','test-tenant','test-admin','target-user',2,'["platform.administrator"]','[]',now())`); err != nil {
		t.Fatal("seed role assignments and role-set evidence", err)
	}
	keyV3, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{0x41})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := NewUserAnonymizeAuthorization(pool, UserAnonymizeAuthorizationConfig{
		ConsumerContract: contracts["authorization"], CacheConsumerContract: contracts["authorization/valkey"], RetentionPolicyVersion: 11,
		MaximumDuration: 4 * time.Second, CurrentKeyVersion: 3, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: keyV3},
	})
	if err != nil {
		t.Fatal(err)
	}
	residue := func() [5]int {
		t.Helper()
		var got [5]int
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.user_role_assignments WHERE tenant_id='test-tenant' AND user_id='target-user'),
 (SELECT count(*) FROM identity.user_role_assignment_updates WHERE tenant_id='test-tenant' AND user_id='target-user'),
 (SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id='test-tenant' AND subject_id='target-user'),
 (SELECT count(*) FROM authorization_subject_authorities WHERE (tenant_id,subject_id) IN (('other-tenant','target-user'),('test-tenant','test-admin'))),
 (SELECT count(*) FROM identity.user_role_assignment_updates WHERE actor_id='target-user')+(SELECT count(*) FROM identity.user_role_assignments WHERE user_id='test-admin')`).Scan(&got[0], &got[1], &got[2], &got[3], &got[4]); err != nil {
			t.Fatal(err)
		}
		return got
	}
	// The kernel installed this table through the v3 migration; a third epoch
	// is initialized and advanced through v3 before the v5 erasure.
	third := authorityv3.AuthorityScope{TenantID: authzv3.TenantID(scope.TenantID), PolicyNamespace: "third-policy", SubjectID: authzv3.SubjectID(scope.UserID)}
	v3tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if initialized, err := authorityv3.InitializeAuthority(ctx, v3tx, third, time.Second); err != nil || initialized.Version != 1 {
		t.Fatal("initialize through v3", err)
	}
	if advanced, err := authorityv3.AdvanceAuthority(ctx, v3tx, third, 1, time.Second); err != nil || advanced.Version != 2 {
		t.Fatal("advance through v3", err)
	}
	if err := v3tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got := residue(); got != [5]int{1, 1, 3, 2, 2} {
		t.Fatal("unexpected authorization fixture", got)
	}
	hold := func(on bool) {
		t.Helper()
		epoch := "privacy_epoch"
		if on {
			epoch = "privacy_epoch+1"
		}
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,privacy_epoch=`+epoch+`
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold<>$3`, string(scope.TenantID), string(scope.UserID), on); err != nil {
			t.Fatal(err)
		}
	}
	hold(true)
	if held, err := owner.Erase(ctx, scope); err != nil || held.State != UserAnonymizeAuthorizationHeld || held.Acknowledgement.Valid() {
		t.Fatal("a held target was erased", held.State, err)
	}
	if got := residue(); got != [5]int{1, 1, 3, 2, 2} {
		t.Fatal("a held erasure changed authorization state", got)
	}
	hold(false)
	if _, err := owner.Status(ctx, scope); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal("an absent acknowledgement was readable", err)
	}
	erased, err := owner.Erase(ctx, scope)
	if err != nil || erased.State != UserAnonymizeAuthorizationApplied || erased.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementApplied ||
		erased.Acknowledgement.Record().ConsumerID != "authorization" || erased.Acknowledgement.Record().EvidenceKeyVersion != 3 {
		t.Fatal("erase the target's authorization state", erased.State, err)
	}
	if got := residue(); got != [5]int{0, 0, 0, 2, 2} {
		t.Fatal("erasure missed target state or reached another subject, tenant or actor-only evidence", got)
	}
	wire, _ := erased.Acknowledgement.MarshalBinary()
	hold(true)
	for range 2 {
		again, err := owner.Erase(ctx, scope)
		if replay, _ := again.Acknowledgement.MarshalBinary(); err != nil || again.State != UserAnonymizeAuthorizationApplied || !bytes.Equal(wire, replay) {
			t.Fatal("a retry or later hold did not return the original acknowledgement", err)
		}
	}
	hold(false)
	store, err := authority.NewAuthorityStore(pool.Raw(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	erasedScope := authority.AuthorityScope{TenantID: "test-tenant", PolicyNamespace: identitySelfPolicy, SubjectID: "target-user"}
	if _, err := store.Get(ctx, erasedScope); !errors.Is(err, authority.ErrAuthorityDenied) {
		t.Fatal("an erased authority was readable", err)
	}
	// The v5 erasure left v3-shaped storage that v3 itself reads as erased.
	v3check, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = v3check.Rollback(ctx) }()
	for _, erased := range []struct {
		namespace string
		version   uint64
	}{{identitySelfPolicy, 7}, {"third-policy", 2}} {
		v3scope := authorityv3.AuthorityScope{TenantID: third.TenantID, PolicyNamespace: erased.namespace, SubjectID: third.SubjectID}
		if err := authorityv3.RequireAuthority(ctx, v3check, v3scope, erased.version, time.Second); !errors.Is(err, authorityv3.ErrAuthorityDenied) {
			t.Fatal("v3 still required an epoch v5 erased", erased.namespace, err)
		}
	}
	if err := v3check.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	cached, err := owner.CompleteCache(ctx, scope)
	if err != nil || cached.State != UserAnonymizeAuthorizationApplied || cached.Acknowledgement.Record().Status != identity.LifecycleAcknowledgementNotApplicable ||
		cached.Acknowledgement.Record().ConsumerID != "authorization/valkey" {
		t.Fatal("record the cited authorization/valkey not-applicable", cached.State, err)
	}
	if status, err := owner.CacheStatus(ctx, scope); err != nil || status.Record().Status != identity.LifecycleAcknowledgementNotApplicable {
		t.Fatal("read the authorization/valkey acknowledgement", err)
	}
	applyAuthorization := func(consumer string) {
		t.Helper()
		var application *UserAnonymizeAuthorizationApplication
		var err error
		if consumer == "authorization" {
			application, err = NewUserAnonymizeAuthorizationApplication(pool, UserAnonymizeAuthorizationApplicationConfig{
				ConsumerContract: contracts[consumer], RetentionPolicyVersion: 11, MaximumDuration: 4 * time.Second, Completion: owner,
			})
		} else {
			application, err = NewUserAnonymizeAuthorizationCacheApplication(pool, UserAnonymizeAuthorizationCacheApplicationConfig{
				ConsumerContract: contracts[consumer], RetentionPolicyVersion: 11, MaximumDuration: 4 * time.Second, Completion: owner,
			})
		}
		if err != nil {
			t.Fatal(err)
		}
		applied, err := application.Apply(ctx, scope)
		if err != nil || applied.EvidenceKeyVersion != 3 || applied.AcknowledgementDigest == ([32]byte{}) {
			t.Fatal("apply the "+consumer+" acknowledgement", err)
		}
		if status, err := application.Status(ctx, scope); err != nil || status != applied {
			t.Fatal("the "+consumer+" owner status did not read the applied record", err)
		}
	}
	applyAuthorization("authorization")
	applyAuthorization("authorization/valkey")
	var recorded int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=1 AND consumer_id IN ('authorization','authorization/valkey')`, string(scope.TenantID), string(scope.CascadeID)).Scan(&recorded); err != nil || recorded != 2 {
		t.Fatal("the identity owner did not record both authorization applications", recorded, err)
	}
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM identity.user_anonymize_authorization_acknowledgements`); err == nil {
		t.Fatal("authorization acknowledgements were mutable")
	}
}

func installUserAnonymizeAuthorizationHistory(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	// Only the role assignment step itself; its base is already installed.
	roles, err := (AdminRoleAssignmentMigrationSource{Base: MigrationSource{}, Version: 900}).Load(ctx)
	if err != nil || len(roles) == 0 {
		t.Fatal("load the role assignment history", err)
	}
	steps := []migrations.Migration{roles[len(roles)-1]}
	for _, source := range []migrations.Source{
		UserAnonymizeMFAApplicationMigrationSource{Version: 22, ValidationVersion: 23},
		UserAnonymizeConsumerOwnerMigrationSource{Version: 24, ValidationVersion: 25},
		UserAnonymizeAuthorizationMigrationSource{Version: 26},
		UserAnonymizeAuthorizationRoleEvidenceIndexMigrationSource{Version: 27},
	} {
		loaded, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		steps = append(steps, loaded...)
	}
	index, err := authority.AuthoritySubjectIndexMigration(28)
	if err != nil {
		t.Fatal(err)
	}
	sqls, err := migrationSQL(steps, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sql := range append(sqls, index.Up) {
		if _, err := pool.Raw().Exec(ctx, sql); err != nil {
			t.Fatal("install authorization anonymization history", err)
		}
	}
}
