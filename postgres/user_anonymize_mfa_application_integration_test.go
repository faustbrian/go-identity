//go:build integration

package postgres

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// This trusted native-store boundary authenticates a persisted acknowledgement;
// it deliberately does not implement or claim native MFA material completion.
type testUserAnonymizeNativeMFASource struct {
	testUserAnonymizeNativeSessionSource
}

func (s testUserAnonymizeNativeMFASource) ReadUserAnonymizeMFACompletion(ctx context.Context, tx pgx.Tx, scope UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	return s.read(ctx, tx, scope, "identity/mfa")
}

func TestUserAnonymizeMFAApplicationNativeAdmissionAndRecovery(t *testing.T) {
	proveUserAnonymizeServiceAdmission(t, func(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contracts map[string]StatusConsumerContract) {
		proveUserAnonymizeMFAApplication(t, ctx, pool, result, contracts["identity/mfa"])
	})
}

func proveUserAnonymizeMFAApplication(t *testing.T, ctx context.Context, pool *database.Pool, result identity.CommandResult, contract StatusConsumerContract) {
	t.Helper()
	scope := UserAnonymizeCascadeScope{TenantID: result.Binding.TenantID, UserID: result.Binding.UserID,
		CascadeID: result.UserAnonymize.CascadeID, Generation: result.UserAnonymize.Generation}
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(7, [32]byte{0x72})
	if err != nil {
		t.Fatal(err)
	}
	source := testUserAnonymizeNativeMFASource{testUserAnonymizeNativeSessionSource{key: key}}
	incumbents := func() string {
		t.Helper()
		var snapshot string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(a) ORDER BY consumer_id)::text
 FROM identity.user_anonymize_consumer_applications a WHERE tenant_id=$1 AND cascade_id=$2 AND consumer_id<>'identity/mfa'`,
			string(scope.TenantID), string(scope.CascadeID)).Scan(&snapshot); err != nil {
			t.Fatal("read populated incumbent application history", err)
		}
		return snapshot
	}
	before := incumbents()
	// The all-consumer widening refuses any predecessor but the validated MFA
	// allowance: here the locale history is still the live one.
	early, err := (UserAnonymizeConsumerOwnerMigrationSource{Version: 24, ValidationVersion: 25}).Load(ctx)
	if err != nil || len(early) != 2 {
		t.Fatal("load the all-consumer owner expansion", err)
	}
	if _, err := pool.Raw().Exec(ctx, early[0].UpSQL()); err == nil || !strings.Contains(err.Error(), "not the validated MFA predecessor") {
		t.Fatal("owner widening accepted a predecessor other than the MFA allowance", err)
	}
	if incumbents() != before {
		t.Fatal("refused owner widening changed an incumbent application")
	}
	steps, err := (UserAnonymizeMFAApplicationMigrationSource{Version: 22, ValidationVersion: 23}).Load(ctx)
	if err != nil || len(steps) != 2 {
		t.Fatal("load the additive MFA owner expansion", err)
	}
	for i, step := range steps {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("expand the populated existing kernel history", err)
		}
		var validated bool
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.user_anonymize_consumer_applications'::regclass
 AND conname='user_anonymize_consumer_applications_supported_owner'`).Scan(&validated); err != nil || validated != (i == 1) {
			t.Fatal("MFA owner allowance must expand and validate in separate phases", err)
		}
		if incumbents() != before {
			t.Fatal("forward migration changed an incumbent application")
		}
	}
	// The one all-consumer widening replaces the MFA allowance in place.
	owners, err := (UserAnonymizeConsumerOwnerMigrationSource{Version: 24, ValidationVersion: 25}).Load(ctx)
	if err != nil || len(owners) != 2 {
		t.Fatal("load the all-consumer owner expansion", err)
	}
	for i, step := range owners {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("expand the owner allowance to every frozen consumer", err)
		}
		var validated bool
		var definition string
		if err := pool.Raw().QueryRow(ctx, `SELECT convalidated,pg_catalog.pg_get_constraintdef(oid) FROM pg_catalog.pg_constraint
 WHERE conrelid='identity.user_anonymize_consumer_applications'::regclass
 AND conname='user_anonymize_consumer_applications_supported_owner'`).Scan(&validated, &definition); err != nil || validated != (i == 1) {
			t.Fatal("all-consumer owner allowance must expand and validate in separate phases", err)
		}
		for _, consumer := range identity.UserAnonymizeConsumers() {
			if !strings.Contains(definition, "'"+consumer+"'") {
				t.Fatal("owner allowance omits a frozen consumer", consumer)
			}
		}
		if incumbents() != before {
			t.Fatal("owner widening changed an incumbent application")
		}
	}
	if err := RequireUserAnonymizeConsumerOwners(ctx, pool); err != nil {
		t.Fatal("widened allowance did not pass readiness", err)
	}
	config := UserAnonymizeMFAApplicationConfig{
		ConsumerContract: contract, RetentionPolicyVersion: result.UserAnonymize.RetentionPolicyVersion,
		MaximumDuration: 4 * time.Second, Completion: source,
	}
	worker, err := NewUserAnonymizeMFAApplication(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeMFA{}) {
		t.Fatal("held incomplete MFA without a durable source acknowledgement must stay pending", err)
	}
	if got, err := worker.Status(ctx, scope); !errors.Is(err, ErrUserAnonymizeMFAApplicationAbsent) || got != (AppliedUserAnonymizeMFA{}) {
		t.Fatal("missing MFA evidence cannot borrow an incumbent application", err)
	}
	spec := identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "identity/mfa", ContractVersion: contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: lifecycleEventID(result.Binding.CommandID, 0), EventSchemaMajor: 1,
		CheckpointVersion: 4, MutationVersion: 4, Status: identity.LifecycleAcknowledgementApplied,
		OccurredAtMicroseconds: time.Now().UTC().UnixMicro(),
	}
	seed := func(spec identity.LifecycleAcknowledgementSpecV1) identity.LifecycleAcknowledgementV1 {
		t.Helper()
		ack, err := identity.SealLifecycleAcknowledgementV1(spec, key)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := ack.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		_, err = pool.Raw().Exec(ctx, `INSERT INTO public.identity_test_applied_session_source VALUES($1,$2,$3,$4::text::numeric,'identity/mfa',$5)
 ON CONFLICT(tenant_id,user_id,cascade_id,generation,consumer_id) DO UPDATE SET wire=EXCLUDED.wire`,
			string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), wire)
		if err != nil {
			t.Fatal("persist canonical native MFA evidence at the selected source boundary", err)
		}
		return ack
	}
	for _, variant := range []struct {
		name   string
		change func(*identity.LifecycleAcknowledgementSpecV1)
	}{
		{"other consumer", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ConsumerID = "webauthn" }},
		{"old generation", func(s *identity.LifecycleAcknowledgementSpecV1) { s.Generation++ }},
		{"other event", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.EventID = lifecycleEventID(result.Binding.CommandID, 1)
		}},
		{"other contract", func(s *identity.LifecycleAcknowledgementSpecV1) { s.ContractVersion++ }},
		{"mismatched revision", func(s *identity.LifecycleAcknowledgementSpecV1) { s.MutationVersion-- }},
		{"incomplete", func(s *identity.LifecycleAcknowledgementSpecV1) {
			s.Status, s.LimitationCode = identity.LifecycleAcknowledgementPending, identity.LifecycleLimitationDependencyUnavailable
			s.CheckpointVersion, s.MutationVersion = 0, 0
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			other := spec
			variant.change(&other)
			seed(other)
			if got, err := worker.Apply(ctx, scope); err == nil || got != (AppliedUserAnonymizeMFA{}) {
				t.Fatal("inexact or incomplete native evidence applied", err)
			}
			var applications int
			if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.user_anonymize_consumer_applications
 WHERE tenant_id=$1 AND cascade_id=$2`, string(scope.TenantID), string(scope.CascadeID)).Scan(&applications); err != nil || applications != 3 {
				t.Fatal("rejected MFA evidence changed the populated incumbent application history", err)
			}
		})
	}
	proof := seed(spec).Record()
	for _, variant := range []struct {
		name   string
		change func(*UserAnonymizeCascadeScope)
	}{
		{"tenant", func(s *UserAnonymizeCascadeScope) { s.TenantID = "other-tenant" }},
		{"subject", func(s *UserAnonymizeCascadeScope) { s.UserID = "test-admin" }},
		{"generation", func(s *UserAnonymizeCascadeScope) { s.Generation++ }},
		{"cascade", func(s *UserAnonymizeCascadeScope) { s.CascadeID = "AgICAgICAgICAgICAgICAg" }},
	} {
		t.Run("wrong "+variant.name, func(t *testing.T) {
			other := scope
			variant.change(&other)
			if got, err := worker.Apply(ctx, other); err == nil || got != (AppliedUserAnonymizeMFA{}) {
				t.Fatal("another admission borrowed original MFA completion", err)
			}
		})
	}
	got, err := worker.Apply(ctx, scope)
	if err != nil || got.AcknowledgementDigest != proof.Digest || got.EvidenceKeyVersion != proof.EvidenceKeyVersion || got.AppliedAt.IsZero() {
		t.Fatal("apply the exact authenticated already-durable MFA receipt through the incumbent kernel owner", err)
	}
	// An independently opened primary pool models a lost caller connection;
	// historical Status must not depend on re-reading the native source.
	var databaseName string
	if err := pool.Raw().QueryRow(ctx, `SELECT current_database()`).Scan(&databaseName); err != nil {
		t.Fatal(err)
	}
	reconnected, err := database.Connect(ctx, database.Config{DSN: os.Getenv("IDENTITY_POSTGRES_TEST_DSN"), MaxConns: 1,
		Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = databaseName; return nil },
	})
	if err != nil {
		t.Fatal("reconnect to the exact owned primary", err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := reconnected.Close(closeCtx); err != nil {
			t.Error("close reconnected primary", err)
		}
	}()
	restarted, err := NewUserAnonymizeMFAApplication(reconnected, config)
	if err != nil {
		t.Fatal(err)
	}
	if observed, err := restarted.Status(ctx, scope); err != nil || observed != got {
		t.Fatal("reconnect must recover the original MFA application", err)
	}
	if observed, err := restarted.Apply(ctx, scope); err != nil || observed != got {
		t.Fatal("exact native evidence redelivery must be idempotent after reconnect", err)
	}
	// A changed native observation cannot replace the original application.
	changed := spec
	changed.CheckpointVersion, changed.MutationVersion = 5, 5
	seed(changed)
	if observed, err := restarted.Apply(ctx, scope); err == nil || observed != (AppliedUserAnonymizeMFA{}) {
		t.Fatal("a successor source proof must not replace the original application", err)
	}
	if _, err := pool.Raw().Exec(ctx, `DELETE FROM public.identity_test_applied_session_source WHERE consumer_id='identity/mfa'`); err != nil {
		t.Fatal(err)
	}
	if observed, err := restarted.Status(ctx, scope); err != nil || observed != got {
		t.Fatal("historical application must survive native source unavailability", err)
	}
	if incumbents() != before {
		t.Fatal("MFA application changed an incumbent owner")
	}
	var applications, consumers int
	var disposition, state string
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.user_anonymize_consumer_applications WHERE tenant_id=$1 AND cascade_id=$2),
 (SELECT count(*) FROM identity.user_anonymize_consumers WHERE tenant_id=$1 AND cascade_id=$2),
 (SELECT privacy_disposition FROM identity.users WHERE tenant_id=$1 AND user_id=$3),
 (SELECT state FROM identity.user_anonymize_cascades WHERE tenant_id=$1 AND cascade_id=$2)`,
		string(scope.TenantID), string(scope.CascadeID), string(scope.UserID)).Scan(&applications, &consumers, &disposition, &state); err != nil ||
		applications != 4 || consumers != 28 || disposition != "anonymization-pending" || state != "pending" {
		t.Fatal("MFA settlement must leave every other required consumer and the account pending", err)
	}
	// This consumer changes only the fixed owner literal in the incumbent
	// lookup. Each joined tuple is constrained by its complete unique key.
	// These unforced warm hit/miss samples establish the executed shape, not
	// a production-scale throughput or cold-cache claim.
	t.Log("read predicate: four application rows, 28 frozen consumers, one cascade; string bindings tenant/cascade/generation/user/retention, int64 contract, []byte fingerprint; original unique indexes, no concurrent load")
	for _, candidate := range []struct{ name, cascade string }{
		{"hit", string(scope.CascadeID)}, {"miss", "AgICAgICAgICAgICAgICAg"},
	} {
		for sample := range 3 {
			rows, err := pool.Raw().Query(ctx, "EXPLAIN (ANALYZE, BUFFERS, TIMING OFF) "+readUserAnonymizeMFAApplicationSQL,
				string(scope.TenantID), candidate.cascade, strconv.FormatUint(scope.Generation, 10), string(scope.UserID),
				strconv.FormatUint(config.RetentionPolicyVersion, 10), int64(contract.Version), contract.Fingerprint[:])
			if err != nil {
				t.Fatal("measure exact reused MFA application predicate", err)
			}
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				t.Log(candidate.name, sample, line)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	// A per-consumer source applied after the widening narrows the allowance
	// back to its own list. The MFA source validates against the four applied
	// rows, so the narrowing installs and readiness must catch it.
	late, err := (UserAnonymizeMFAApplicationMigrationSource{Version: 28, ValidationVersion: 29}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range late {
		if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
			t.Fatal("apply a late MFA application source", err)
		}
	}
	var narrowed identity.ForbiddenError
	if err := RequireUserAnonymizeConsumerOwners(ctx, pool); !errors.As(err, &narrowed) {
		t.Fatal("readiness missed an allowance narrowed by a late MFA source", err)
	}
}
