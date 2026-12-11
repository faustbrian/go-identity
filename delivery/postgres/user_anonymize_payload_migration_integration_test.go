//go:build integration

package postgres

import (
	"context"
	"errors"
	"math"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestUserAnonymizePayloadMigrationPreservesOriginalOwnership(t *testing.T) {
	ctx, pool := intentDatabase(t)
	type fixture struct {
		user, subject, anonymous string
	}
	inputs := []fixture{
		{user: "42", subject: "42"},
		{user: "42", subject: "legacy-subject"},
		{subject: "42", anonymous: "42"},
	}
	var originals []preparedIntent
	for _, input := range inputs {
		originals = append(originals, persistOwnershipFixture(t, ctx, pool, input.user, input.subject, input.anonymous))
	}
	snapshot := func() string {
		t.Helper()
		var result string
		if err := pool.QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(d) ORDER BY effect_id)::text FROM identity.delivery_intents d`).Scan(&result); err != nil {
			t.Fatal("retained custody snapshot", err)
		}
		return result
	}
	before := snapshot()
	history, err := (UserAnonymizePayloadMigrationSource{Version: 30, IndexVersion: 31}).Load(ctx)
	if err != nil || len(history) != 2 {
		t.Fatal("ownership migration load", err)
	}
	if history[0].TransactionMode() != migrations.TransactionModeDefault || history[1].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("function and concurrent index must install in separate phases")
	}
	for _, migration := range history {
		if migration.DownSQL() != "" {
			t.Fatal("ownership migration exposes destructive rollback")
		}
		if _, err := pool.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("populated ownership migration", err)
		}
	}
	if after := snapshot(); after != before {
		t.Fatal("ownership migration changed retained custody or state")
	}
	for n, original := range originals {
		var owner *string
		if err := pool.QueryRow(ctx, `SELECT identity.delivery_binding_user(binding_aad)::text FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND effect_id=$3`, original.binding.Deployment, string(original.binding.Command.TenantID), original.binding.Intent.EffectID).Scan(&owner); err != nil {
			t.Fatal("project original ownership", err)
		}
		if inputs[n].anonymous != "" {
			if owner != nil {
				t.Fatal("anonymous subject was projected into the account namespace")
			}
		} else if owner == nil || *owner != inputs[n].user {
			t.Fatal("projection used intent subject instead of original command user")
		}
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE deployment=$1 AND tenant_id=$2 AND identity.delivery_binding_user(binding_aad) COLLATE "C"=$3::identity.directory_id AND ciphertext IS NOT NULL AND identity.delivery_binding_user(binding_aad) IS NOT NULL`, "test", "tenant-a", "42").Scan(&count); err != nil || count != 2 {
		t.Fatal("account lookup omitted legacy custody or included anonymous custody", err)
	}
	var valid bool
	if err := pool.QueryRow(ctx, `SELECT indisvalid AND indisready FROM pg_index WHERE indexrelid='identity.identity_delivery_payload_account'::regclass`).Scan(&valid); err != nil || !valid {
		t.Fatal("ownership index is not usable", err)
	}
	// Unchanged installed writers must populate the expression index without a
	// separate backfill or new ownership column.
	newlyAdmitted := persistOwnershipFixture(t, ctx, pool, "user-after", "legacy-after", "")
	var owner string
	if err := pool.QueryRow(ctx, `SELECT identity.delivery_binding_user(binding_aad)::text FROM identity.delivery_intents WHERE effect_id=$1`, newlyAdmitted.binding.Intent.EffectID).Scan(&owner); err != nil || owner != "user-after" {
		t.Fatal("unchanged writer lost ownership after index installation", err)
	}
}

func TestUserAnonymizePayloadMigrationRequiresOrderedVersions(t *testing.T) {
	for _, source := range []UserAnonymizePayloadMigrationSource{
		{},
		{Version: 30},
		{IndexVersion: 31},
		{Version: 30, IndexVersion: 30},
		{Version: 31, IndexVersion: 30},
		{Version: 30, IndexVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		if history, err := source.Load(context.Background()); !errors.Is(err, delivery.ErrInvalidInput) || history != nil {
			t.Fatal("invalid migration version ordering accepted", err)
		}
	}
	source := UserAnonymizePayloadMigrationSource{Version: 30, IndexVersion: 31}
	if history, err := source.Load(nil); !errors.Is(err, delivery.ErrInvalidInput) || history != nil {
		t.Fatal("missing migration context accepted", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || history != nil {
		t.Fatal("migration ignored cancellation", err)
	}
}

func persistOwnershipFixture(t *testing.T, ctx context.Context, pool *pgxpool.Pool, user, subject, anonymous string) preparedIntent {
	t.Helper()
	codec, binding, payload := custodyFixture(t)
	binding.Command.UserID = identity.UserID(user)
	binding.Command.AnonymousFlowID = anonymous
	binding.Intent.SubjectID = subject
	binding.Intent.EffectID = deliveryEffectID(binding.Deployment, binding.Command, binding.Intent.EffectIndex)
	frozen, envelope, err := codec.seal(ctx, binding, payload, "envelope-a")
	if err != nil {
		t.Fatal("ownership fixture custody", err)
	}
	store, err := newIntentStore("test", codec, map[uint64]providerProfile{1: {name: "test-provider", policyVersion: 1}})
	if err != nil {
		t.Fatal(err)
	}
	plan := identitypostgres.DeliveryPlan{Contributor: store.Descriptor(), Intents: []identitypostgres.DeliveryIntentPlan{frozen.Intent}}
	prepared, err := store.prepare(binding.Command, plan, []identitypostgres.DeliveryEnvelope{envelope})
	if err != nil || len(prepared) != 1 {
		t.Fatal("ownership fixture preparation", err)
	}
	original := prepared[0]
	seedIntentCommand(t, ctx, pool, original)
	tx := beginIntentTestTransaction(t, ctx, pool)
	if err := persistInTestTransaction(ctx, store, prepared, tx); err != nil {
		t.Fatal("ownership fixture admission", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal("ownership fixture commit", err)
	}
	return original
}
