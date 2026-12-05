//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func anonymizedSessionPayloadDatabase(t *testing.T) (context.Context, *database.Pool, *Repository) {
	t.Helper()
	ctx, pool, _ := anonymousSessionDatabase(t)
	for _, source := range []migrations.Source{
		RotationMigrationSource{Schema: "session_store", Version: 30},
		UpdateMigrationSource{Schema: "session_store", Version: 31},
		TransferMigrationSource{Schema: "session_store", Version: 32},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
				t.Fatal("install native payload dependencies", err)
			}
		}
	}
	repository, err := NewRepository(pool, Config{Schema: "session_store", MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, pool, repository
}

func storeAnonymizedSessionPayload(t *testing.T, ctx context.Context, pool *database.Pool, tenant, user, id, state string) session.SessionSpec {
	t.Helper()
	_, record := anonymousSessionMappingFixture(t)
	spec, _ := record.Bindings()
	spec.TenantID, spec.UserID, spec.SessionID, spec.FamilyID = identity.TenantID(tenant), identity.UserID(user), id, id+"-family"
	spec.Lookup = session.TokenDigest{KeyVersion: 1, Sum: sha256.Sum256([]byte(tenant + ":" + user + ":" + id))}
	spec.IssuedAt = time.Date(2099, 1, 1, 0, 0, 0, 123, time.UTC)
	if state == "revoked" {
		spec.IssuedAt = spec.IssuedAt.AddDate(-90, 0, 0)
	}
	spec.LastActivityAt, spec.Authentication.AnonymousAt = spec.IssuedAt, spec.IssuedAt
	keys, err := SessionAuthorityKeys(spec.TenantID, spec.UserID, spec.FamilyID, spec.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	vector, _ := spec.Authority.Bindings()
	vector.Tenant.ScopeKey = "tenant:" + tenant
	vector.User.ScopeKey = "user:" + tenant + ":" + user
	vector.Identifier.ScopeKey = "identifier:" + tenant + ":" + user
	vector.Credential.ScopeKey = "credential:" + tenant + ":" + user
	vector.Authorization.ScopeKey = "authorization:" + tenant + ":" + user
	vector.Session.ScopeKey, vector.SessionFamily.ScopeKey = keys.Session, keys.Family
	spec.Authority, err = session.NewAuthoritySnapshot(vector)
	if err != nil {
		t.Fatal(err)
	}
	record, err = session.NewSession(spec)
	if err != nil {
		t.Fatal("construct genuine session payload", err)
	}
	payload, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1) ON CONFLICT DO NOTHING`, tenant, user); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.families(tenant_id,family_id,user_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, tenant, spec.FamilyID, user, spec.IssuedAt.Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,$5,1,$6,$7,$8::jsonb)`, tenant, id, user, spec.FamilyID, state, spec.Lookup.Sum[:], expiry, string(payload)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_labels(tenant_id,session_id,label) VALUES($1,$2,'private device label')`, tenant, id); err != nil {
		t.Fatal(err)
	}
	return spec
}

func TestAnonymizedSessionPayloadPruning(t *testing.T) {
	ctx, pool, repository := anonymizedSessionPayloadDatabase(t)
	var selected []session.SessionSpec
	for _, row := range [][2]string{{"a-active", "active"}, {"b-revoked", "revoked"}, {"c-active", "active"}} {
		selected = append(selected, storeAnonymizedSessionPayload(t, ctx, pool, "payload-tenant", "target", row[0], row[1]))
	}
	storeAnonymizedSessionPayload(t, ctx, pool, "payload-tenant", "other", "other-session", "active")
	storeAnonymizedSessionPayload(t, ctx, pool, "foreign-tenant", "target", "foreign-session", "active")
	if got, err := repository.Get(ctx, "payload-tenant", selected[0].SessionID); err != nil || got.Session == (session.Session{}) {
		t.Fatal("fixture is not a readable native session", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_transfer_links(tenant_id,child_session_id,source_session_id,source_version,source_family_version,target_origin,target_audience,delivery) VALUES('payload-tenant','b-revoked','a-active',1,1,'https://target.example','target-audience','response')`); err != nil {
		t.Fatal(err)
	}
	retainedPayload, _, err := encodeRecord(testSession(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT decode(repeat(seed,16),'hex'),'payload-tenant',purpose,decode(repeat('01',32),'hex'),1,decode('a0','hex')
 FROM (VALUES('01','identity.session.refresh'),('02','identity.session.update')) v(seed,purpose)`,
		`INSERT INTO identity.commands(command_id,tenant_id,purpose) SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims WHERE tenant_id='payload-tenant'`,
		`INSERT INTO session_store.token_claims(tenant_id,digest_version,digest,session_id,retired) VALUES('payload-tenant',1,decode(repeat('05',32),'hex'),'retained-predecessor',true)`,
	} {
		if _, err := pool.Raw().Exec(ctx, query); err != nil {
			t.Fatal("seed retained command and digest lineage", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_rotations(tenant_id,command_id,purpose,user_id,session_id,family_id,before_version,after_version,binding_digest,source_digest,successor_digest,intent_digest,source_record,successor_record)
 VALUES('payload-tenant',decode(repeat('01',16),'hex'),'identity.session.refresh','target','retained-predecessor','a-active-family',1,2,decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),$1::jsonb,$1::jsonb)`, string(retainedPayload)); err != nil {
		t.Fatal("seed retained rotation evidence", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_updates(tenant_id,command_id,purpose,user_id,session_id,family_id,before_version,after_version,binding_digest,source_digest,successor_digest,label_digest,intent_digest,source_record,successor_record)
 VALUES('payload-tenant',decode(repeat('02',16),'hex'),'identity.session.update','target','retained-predecessor','a-active-family',2,3,decode(repeat('01',32),'hex'),decode(repeat('02',32),'hex'),decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),decode(repeat('05',32),'hex'),$1::jsonb,$1::jsonb)`, string(retainedPayload)); err != nil {
		t.Fatal("seed retained update evidence", err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.retired_tokens(tenant_id,digest_version,digest,user_id,session_id,family_id,before_version,command_id,expires_at)
 VALUES('payload-tenant',1,decode(repeat('05',32),'hex'),'target','retained-predecessor','a-active-family',1,decode(repeat('01',16),'hex'),'2099-01-02T00:00:00.000000000Z')`); err != nil {
		t.Fatal("seed retained terminal evidence", err)
	}
	assertState := func(query pgx.Tx, wantSessions, wantLabels, wantLinks, wantRetired int) {
		t.Helper()
		var sessions, labels, links, retired, families, survivors, rotations, updates, historical int
		err := query.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id='payload-tenant' AND user_id='target'),
 (SELECT count(*) FROM session_store.session_labels WHERE tenant_id='payload-tenant' AND session_id IN ('a-active','b-revoked','c-active')),
 (SELECT count(*) FROM session_store.session_transfer_links),
 (SELECT count(*) FROM session_store.token_claims WHERE tenant_id='payload-tenant' AND session_id IN ('a-active','b-revoked','c-active') AND retired),
 (SELECT count(*) FROM session_store.families WHERE tenant_id='payload-tenant' AND user_id='target' AND version=1 AND state='active'),
 (SELECT count(*) FROM session_store.sessions WHERE user_id='other' OR tenant_id='foreign-tenant'),
 (SELECT count(*) FROM session_store.session_rotations WHERE tenant_id='payload-tenant' AND user_id='target'),
 (SELECT count(*) FROM session_store.session_updates WHERE tenant_id='payload-tenant' AND user_id='target'),
 (SELECT count(*) FROM session_store.retired_tokens r JOIN session_store.token_claims c USING(tenant_id,digest_version,digest) WHERE r.tenant_id='payload-tenant' AND r.user_id='target' AND c.retired)`).Scan(&sessions, &labels, &links, &retired, &families, &survivors, &rotations, &updates, &historical)
		if err != nil || sessions != wantSessions || labels != wantLabels || links != wantLinks || retired != wantRetired || families != 3 || survivors != 2 || rotations != 1 || updates != 1 || historical != 1 {
			t.Fatal("payload pruning changed the wrong scope or retained authority", sessions, labels, links, retired, families, survivors, rotations, updates, historical, err)
		}
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	removed, remaining, err := repository.pruneAnonymizedSessionPayloads(ctx, tx, "payload-tenant", "target", 2)
	if err != nil || removed != 2 || !remaining {
		t.Fatal("bounded batch did not include both payload states", removed, remaining, err)
	}
	assertState(tx, 1, 1, 0, 2)
	var last string
	if err := tx.QueryRow(ctx, `SELECT session_id FROM session_store.sessions WHERE tenant_id='payload-tenant' AND user_id='target'`).Scan(&last); err != nil || last != "c-active" {
		t.Fatal("batch ignored ascending owner key", last, err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	assertState(tx, 3, 3, 1, 0)
	if removed, remaining, err = repository.pruneAnonymizedSessionPayloads(ctx, tx, "payload-tenant", "target", 2); err != nil || removed != 2 || !remaining {
		t.Fatal("repeated rolled-back batch changed result", removed, remaining, err)
	}
	if removed, remaining, err = repository.pruneAnonymizedSessionPayloads(ctx, tx, "payload-tenant", "target", 2); err != nil || removed != 1 || remaining {
		t.Fatal("last batch failed to drain exact subject", removed, remaining, err)
	}
	assertState(tx, 0, 0, 0, 3)
	if removed, remaining, err = repository.pruneAnonymizedSessionPayloads(ctx, tx, "payload-tenant", "target", 2); err != nil || removed != 0 || remaining {
		t.Fatal("empty subject was not idempotent", removed, remaining, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Lookup(ctx, "payload-tenant", selected[0].Lookup); !errors.Is(err, ErrRecordAbsent) {
		t.Fatal("pruned original payload remained readable", err)
	}
}

func TestAnonymizedSessionPayloadTransferFanout(t *testing.T) {
	ctx, pool, repository := anonymizedSessionPayloadDatabase(t)
	for _, anchor := range []string{"anchor-a", "anchor-b"} {
		storeAnonymizedSessionPayload(t, ctx, pool, "fanout-tenant", "target", anchor, "active")
		for _, suffix := range []string{"1", "2", "3"} {
			child := anchor + "-child-" + suffix
			storeAnonymizedSessionPayload(t, ctx, pool, "fanout-tenant", "other", child, "active")
			if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_transfer_links(tenant_id,child_session_id,source_session_id,source_version,source_family_version,target_origin,target_audience,delivery) VALUES('fanout-tenant',$1,$2,1,1,'https://target.example','target-audience','response')`, child, anchor); err != nil {
				t.Fatal(err)
			}
		}
	}
	for pass, want := range []struct {
		removed, links int
		remaining      bool
	}{{0, 4, true}, {1, 2, true}, {1, 0, false}} {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		removed, remaining, err := repository.pruneAnonymizedSessionPayloads(ctx, tx, "fanout-tenant", "target", 2)
		if err != nil || removed != want.removed || remaining != want.remaining {
			t.Fatal("payload deletion bypassed the shared outgoing-link budget", pass, removed, remaining, err)
		}
		var links, children int
		if err := tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM session_store.session_transfer_links WHERE tenant_id='fanout-tenant'),
 (SELECT count(*) FROM session_store.sessions WHERE tenant_id='fanout-tenant' AND user_id='other')`).Scan(&links, &children); err != nil || links != want.links || children != 6 {
			t.Fatal("batch erased unbounded outgoing links or foreign child payloads", pass, links, children, err)
		}
		if pass == 0 {
			var child string
			if err := tx.QueryRow(ctx, `SELECT session_id FROM session_store.sessions s
 WHERE tenant_id='fanout-tenant' AND user_id='other'
 AND NOT EXISTS(SELECT 1 FROM session_store.session_transfer_links l WHERE l.tenant_id=s.tenant_id AND l.child_session_id=s.session_id) LIMIT 1`).Scan(&child); err != nil {
				t.Fatal("select a surviving child whose link was drained", err)
			}
			late, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer late.Rollback(ctx)
			if _, err := late.Exec(ctx, `SET LOCAL lock_timeout='50ms'`); err != nil {
				t.Fatal(err)
			}
			_, err = late.Exec(ctx, `INSERT INTO session_store.session_transfer_links(tenant_id,child_session_id,source_session_id,source_version,source_family_version,target_origin,target_audience,delivery) VALUES('fanout-tenant',$1,'anchor-a',1,1,'https://target.example','target-audience','response')`, child)
			if failure, ok := errors.AsType[*pgconn.PgError](err); !ok || failure.Code != "55P03" {
				t.Fatal("selected anchor allowed a new link before Work ended", err)
			}
			if err := late.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAnonymizedSessionPayloadWithoutTransferSchema(t *testing.T) {
	ctx, pool, repository := anonymizedSessionPayloadDatabase(t)
	// This optional suffix is absent in supported native deployments. A
	// same-named unrelated relation must not change that exact-schema fact.
	if _, err := pool.Raw().Exec(ctx, `DROP TABLE session_store.session_transfer_links; CREATE TABLE public.session_transfer_links(marker integer)`); err != nil {
		t.Fatal(err)
	}
	spec := storeAnonymizedSessionPayload(t, ctx, pool, "payload-tenant", "target", "no-transfer", "active")
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if removed, remaining, err := repository.pruneAnonymizedSessionPayloads(ctx, tx, spec.TenantID, spec.UserID, 1); err != nil || removed != 1 || remaining {
		t.Fatal("optional transfer migration became a pruning prerequisite", removed, remaining, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestAnonymizedSessionPayloadClaimIntegrity(t *testing.T) {
	ctx, pool, repository := anonymizedSessionPayloadDatabase(t)
	for _, mode := range []string{"missing", "foreign", "not-retired"} {
		t.Run(mode, func(t *testing.T) {
			spec := storeAnonymizedSessionPayload(t, ctx, pool, "payload-tenant", mode, "session-"+mode, "active")
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			// Simulate damaged installed storage only inside this rolled-back
			// fixture; production pruning must never silently bless it.
			if _, err := tx.Exec(ctx, `ALTER TABLE session_store.token_claims DISABLE TRIGGER immutable_token_claim`); err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "missing":
				_, err = tx.Exec(ctx, `DELETE FROM session_store.token_claims WHERE tenant_id=$1 AND digest_version=1 AND digest=$2`, string(spec.TenantID), spec.Lookup.Sum[:])
			case "foreign":
				_, err = tx.Exec(ctx, `UPDATE session_store.token_claims SET session_id='foreign-owner' WHERE tenant_id=$1 AND digest_version=1 AND digest=$2`, string(spec.TenantID), spec.Lookup.Sum[:])
			case "not-retired":
				_, err = tx.Exec(ctx, `ALTER TABLE session_store.sessions DISABLE TRIGGER retire_deleted_session_digest`)
			}
			if err != nil {
				t.Fatal(err)
			}
			if removed, remaining, err := repository.pruneAnonymizedSessionPayloads(ctx, tx, spec.TenantID, spec.UserID, 1); err == nil || removed != 0 || remaining {
				t.Fatal("corrupt original claim was accepted", removed, remaining, err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := repository.Get(ctx, spec.TenantID, spec.SessionID); err != nil {
				t.Fatal("failed prune escaped caller rollback", err)
			}
			var retired bool
			if err := pool.Raw().QueryRow(ctx, `SELECT retired FROM session_store.token_claims WHERE tenant_id=$1 AND digest_version=1 AND digest=$2`, string(spec.TenantID), spec.Lookup.Sum[:]).Scan(&retired); err != nil || retired {
				t.Fatal("failed prune changed original claim", retired, err)
			}
		})
	}
}
