//go:build integration

package postgres

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestRequestKeyExpiryInputErasure(t *testing.T) {
	dsn := os.Getenv("IDENTITY_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback identity_test required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("disposable cluster unavailable")
	}
	defer func() { _ = admin.Close(context.Background()) }()
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "request_key_expiry_input_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted+" WITH (FORCE)"); err != nil {
			t.Error("database cleanup failed")
		}
	}()
	config.Database = name
	db := stdlib.OpenDB(*config)
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	// The shared guard is split by the password change input history, as
	// RequestKeyExpiryInputMigrationSource requires.
	prepared := RequestKeyPreparationMigrationSource{Base: RequestKeyMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	split := UserAnonymizePasswordChangeInputMigrationSource{Base: SCIMStandalonePreparationDispositionMigrationSource{Base: prepared, Version: 12, ValidationVersion: 13}, Version: 14}
	runner, err := migrations.NewRunner(RequestKeyExpiryMigrationSource{Base: split, Version: 15}, backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install request-key expiry history", err)
	}
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 4, Configure: func(native *database.PoolConfig) error { native.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		_ = pool.Close(cleanup)
	}()
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: queryDecision(func(context.Context, authorization.DecisionContext) (authorization.Decision, error) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	})}
	conf := CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: time.Second, LeaseDuration: time.Second, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}}
	requestKeys, err := NewRequestKeyConfig("test", [32]byte{2}, policy)
	if err != nil {
		t.Fatal(err)
	}
	scope := RequestKeyScope{TenantID: "tenant", ActorID: "actor", ActorKind: authorization.SubjectUser, Method: "POST"}
	intent, _ := identity.NewRequestIntent([]identity.FeatureField{{Name: "target", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: "user-original"}}})
	_, command, _ := featurePlanFixture(t)
	spec, _ := command.Feature()
	testExpiredAdminPasswordSetInputErasure(t, ctx, pool, conf, policy, requestKeys, scope, intent, spec.Binding)
}

// An admin password set request key whose command never started is listed
// for the trusted worker, stays Unknown before its sealed deadline, and is
// then fenced with its sealed input erased in the same write. The guard
// refuses any other erasure of a listed route's input.
func testExpiredAdminPasswordSetInputErasure(t *testing.T, ctx context.Context, pool *database.Pool, conf CoordinatorConfig, policy CommandQueryPolicy, requestKeys RequestKeyConfig, base RequestKeyScope, intent identity.RequestIntent, template identity.CommandBinding) {
	t.Helper()
	if err := RequireRequestKeyExpiryInputErasure(ctx, pool); !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("expiry input erasure was ready before its guard", err)
	}
	steps, err := (RequestKeyExpiryInputMigrationSource{Version: 16}).Load(ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal("load expiry input guard", err)
	}
	if _, err := pool.Raw().Exec(ctx, steps[0].UpSQL()); err != nil {
		t.Fatal("install expiry input guard", err)
	}
	if err := RequireRequestKeyExpiryInputErasure(ctx, pool); err != nil {
		t.Fatal("installed expiry input guard was not ready", err)
	}
	op := identity.AdminPasswordSetOperation()
	scope := base
	scope.RouteID = op.OperationID
	deadline := time.Now().UTC().Add(2 * time.Second)
	binding := func(b RequestKeyPreparationBinding) identity.CommandBinding {
		out := template
		out.CommandID, out.TenantID, out.ActorID, out.ActorKind = b.Admission.CommandID, b.Scope.TenantID, b.Scope.ActorID, b.Scope.ActorKind
		out.OperationID, out.SchemaID, out.SchemaVersion = op.OperationID, op.SchemaID, op.SchemaVersion
		return out
	}
	owner := &adminPasswordSetRequestParticipant{requestPreparationParticipant{scopeFeatureParticipant: scopeFeatureParticipant{operations: []identity.FeatureOperation{op}},
		prepare: func(context.Context, RequestKeyPreparationBinding, identity.RequestIntent) ([]byte, error) {
			return []byte("sealed-admin-password-input"), nil
		},
		restore: func(_ context.Context, b RequestKeyPreparationBinding, _ []byte) (identity.CommandBinding, error) {
			return binding(b), nil
		},
		expiry: func(_ context.Context, b RequestKeyPreparationBinding, _ []byte) (identity.CommandBinding, time.Time, error) {
			return binding(b), deadline, nil
		}}}
	registry, err := NewContributorRegistry([]Contributor{owner})
	if err != nil {
		t.Fatal("admin password set registry", err)
	}
	feature := FeatureRegistration{Contributor: owner.Descriptor(), Operation: op}
	config := conf
	config.QueryPolicy = &policy
	config.EraseExpiredRequestInputs = true
	c, err := NewCoordinatorWithRequestKeys(pool, registry, config, requestKeys)
	if err != nil {
		t.Fatal("admin password set coordinator", err)
	}
	caller := requestKeyCaller(scope)
	keyFor := func(raw string) identity.IdempotencyKey {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	expired, _, err := c.ResolvePreparedRequestKey(ctx, scope, keyFor("admin_expiry"), intent, caller, feature, owner)
	if err != nil {
		t.Fatal("prepare an admin password set request key", err)
	}
	live, _, err := c.ResolvePreparedRequestKey(ctx, scope, keyFor("admin_guarded"), intent, caller, feature, owner)
	if err != nil {
		t.Fatal("prepare a second admin password set request key", err)
	}
	begin := func(t *testing.T) pgx.Tx {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	listed := func() map[identity.CommandID]bool {
		t.Helper()
		out := map[identity.CommandID]bool{}
		var after ExpirableRequestKey
		for {
			page, err := c.SelectExpirableRequestKeys(ctx, feature, after, 1)
			if err != nil {
				t.Fatal("select expirable admin password set keys", err)
			}
			for _, key := range page.Keys {
				out[key.CommandID] = true
			}
			if !page.More {
				return out
			}
			after = page.Next
		}
	}
	if got := listed(); !got[expired.Admission.CommandID] || !got[live.Admission.CommandID] {
		t.Fatal("unstarted admin password set keys were not listed", got)
	}
	// The literal route lets the retained admin input partial index serve
	// the page; the plan is recorded for review.
	if _, err := pool.Raw().Exec(ctx, adminPasswordSetRetainedInputIndexSQL); err != nil {
		t.Fatal("install the retained admin input index", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ANALYZE identity.request_key_mappings`); err != nil {
		t.Fatal(err)
	}
	statement, ok := selectExpirableRequestKeysSQL(op.OperationID)
	if !ok {
		t.Fatal("the admin password set route was not a literal")
	}
	// With so few rows the planner scans the table; with sequential scans
	// disabled it must still find the partial index usable.
	explain := begin(t)
	if _, err := explain.Exec(ctx, `SET LOCAL enable_seqscan=off`); err != nil {
		t.Fatal(err)
	}
	rows, err := explain.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) "+statement, requestKeys.Namespace, nil, nil, 2)
	if err != nil {
		t.Fatal("explain the expirable key page", err)
	}
	var plan []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, line)
	}
	rows.Close()
	_ = explain.Rollback(ctx)
	t.Logf("expirable admin password set key page plan:\n%s", strings.Join(plan, "\n"))
	if !strings.Contains(strings.Join(plan, "\n"), "request_key_mappings_admin_password_set_retained_input") {
		t.Fatal("the literal route did not make the retained admin input index usable")
	}
	if err := RequireRequestKeyExpiryInputErasure(ctx, pool); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER TRIGGER request_key_mapping_preparation_guard ON identity.request_key_mappings RENAME TO request_key_mapping_preparation_guard_moved`); err != nil {
		t.Fatal(err)
	}
	moved := RequireRequestKeyExpiryInputErasure(ctx, pool)
	if _, err := pool.Raw().Exec(ctx, `ALTER TRIGGER request_key_mapping_preparation_guard_moved ON identity.request_key_mappings RENAME TO request_key_mapping_preparation_guard`); err != nil {
		t.Fatal(err)
	}
	if !errors.As(moved, new(identity.ForbiddenError)) {
		t.Fatal("a preparation guard without the route exclusion read as live", moved)
	}
	key := ExpirableRequestKey{TenantID: scope.TenantID, ActorID: scope.ActorID, CommandID: expired.Admission.CommandID}
	if _, err := c.ExpireAbandonedRequestKey(ctx, key, feature, owner); !errors.As(err, new(identity.InProgressError)) {
		t.Fatal("a key before its deadline was not live", err)
	}
	time.Sleep(time.Until(deadline.Add(10 * time.Millisecond)))
	result, err := c.ExpireAbandonedRequestKey(ctx, key, feature, owner)
	if err != nil || result.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("an expired unstarted key was not fenced", result.Outcome, err)
	}
	var erased bool
	if err := pool.Raw().QueryRow(ctx, `SELECT m.request_preparation_ciphertext IS NULL
 AND m.request_preparation_erased_by=substring(k.request_key_expiry_fingerprint FROM 1 FOR 16)
 FROM identity.request_key_mappings m JOIN identity.identity_command_id_claims k USING(command_id)
 WHERE m.command_id=decode(translate($1,'-_','+/')||repeat('=',(4-length($1)%4)%4),'base64') AND k.retired`, string(key.CommandID)).Scan(&erased); err != nil || !erased {
		t.Fatal("the fence did not erase the sealed input with its marker", erased, err)
	}
	if replay, err := c.ExpireAbandonedRequestKey(ctx, key, feature, owner); err == nil || replay.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("an erased fenced key was decided again", replay.Outcome, err)
	}
	if got := listed(); got[key.CommandID] || !got[live.Admission.CommandID] {
		t.Fatal("the fenced key stayed listed or the live key left", got)
	}
	// A fence committed without the opt-in keeps its input until the bounded
	// sweep erases it under the same guard.
	legacyConfig := conf
	legacyConfig.QueryPolicy = &policy
	legacyCoordinator, err := NewCoordinatorWithRequestKeys(pool, registry, legacyConfig, requestKeys)
	if err != nil {
		t.Fatal("legacy coordinator", err)
	}
	deadline = time.Now().UTC().Add(time.Second)
	legacy, _, err := c.ResolvePreparedRequestKey(ctx, scope, keyFor("admin_legacy"), intent, caller, feature, owner)
	if err != nil {
		t.Fatal("prepare a legacy admin password set request key", err)
	}
	time.Sleep(time.Until(deadline.Add(10 * time.Millisecond)))
	legacyKey := ExpirableRequestKey{TenantID: scope.TenantID, ActorID: scope.ActorID, CommandID: legacy.Admission.CommandID}
	if got, err := legacyCoordinator.ExpireAbandonedRequestKey(ctx, legacyKey, feature, owner); err != nil || got.Outcome != identity.CommitOutcomeNotCommitted {
		t.Fatal("a legacy fence was not committed", got.Outcome, err)
	}
	retained := func(id identity.CommandID) bool {
		t.Helper()
		var present bool
		if err := pool.Raw().QueryRow(ctx, `SELECT request_preparation_ciphertext IS NOT NULL FROM identity.request_key_mappings
 WHERE command_id=decode(translate($1,'-_','+/')||repeat('=',(4-length($1)%4)%4),'base64')`, string(id)).Scan(&present); err != nil {
			t.Fatal(err)
		}
		return present
	}
	if !retained(legacyKey.CommandID) {
		t.Fatal("a fence without the opt-in erased its input")
	}
	if erasedCount, err := RetireExpiredRequestInputs(ctx, pool, scope.TenantID, 10); err != nil || erasedCount != 1 || retained(legacyKey.CommandID) || !retained(live.Admission.CommandID) {
		t.Fatal("the sweep did not erase exactly the legacy fenced input", erasedCount, err)
	}
	if again, err := RetireExpiredRequestInputs(ctx, pool, scope.TenantID, 10); err != nil || again != 0 {
		t.Fatal("the sweep erased again", again, err)
	}
	// An input whose codec carries no deadline is refused as forbidden, so
	// the worker counts it unexpirable rather than retrying it.
	dated := owner.expiry
	owner.expiry = func(context.Context, RequestKeyPreparationBinding, []byte) (identity.CommandBinding, time.Time, error) {
		return identity.CommandBinding{}, time.Time{}, identity.ForbiddenError{}
	}
	undated := ExpirableRequestKey{TenantID: scope.TenantID, ActorID: scope.ActorID, CommandID: live.Admission.CommandID}
	_, err = c.ExpireAbandonedRequestKey(ctx, undated, feature, owner)
	owner.expiry = dated
	if !errors.As(err, new(identity.ForbiddenError)) {
		t.Fatal("an undated input was not a forbidden refusal", err)
	}
	_, err = pool.Raw().Exec(ctx, `UPDATE identity.request_key_mappings SET request_preparation_ciphertext=NULL,request_preparation_erased_by=decode(repeat('07',16),'hex')
 WHERE command_id=decode(translate($1,'-_','+/')||repeat('=',(4-length($1)%4)%4),'base64')`, string(live.Admission.CommandID))
	var sqlErr *pgconn.PgError
	if !errors.As(err, &sqlErr) || sqlErr.Code != "23514" {
		t.Fatal("the guard admitted an erasure without an expiry fence", err)
	}
}

// adminPasswordSetRequestParticipant registers the admin password set
// operation under the native password owner's descriptor.
type adminPasswordSetRequestParticipant struct{ requestPreparationParticipant }

func (*adminPasswordSetRequestParticipant) Descriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}
}
