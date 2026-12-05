//go:build integration

package postgres

import (
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestAnonymizedSessionCacheTargetReaderRetainsExactTargetsAfterCleanup(t *testing.T) {
	ctx, pool, _ := anonymizedSessionPayloadDatabase(t)
	installDisposedSessionRecoveryHistory(t, ctx, pool)
	const tenant, subject = "cache-target-tenant", "target"
	ids := []string{"target-aa", "target-ab", "target-ac"}
	for _, id := range ids {
		storeAnonymizedSessionPayload(t, ctx, pool, tenant, subject, id, "active")
	}
	storeAnonymizedSessionPayload(t, ctx, pool, tenant, "neighbor", "neighbor-aa", "active")
	storeAnonymizedSessionPayload(t, ctx, pool, "other-cache-tenant", subject, ids[0], "active")
	const directoryOnly = "directory-ä"
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1)`, tenant, directoryOnly); err != nil {
		t.Fatal("seed a canonical directory account without a native session", err)
	}
	// Seed the native issuance projection for this repository boundary. The
	// separate native issuance tests exercise the atomic production writer.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO session_store.session_issuances
 (tenant_id,command_id,purpose,user_id,session_id,family_id,binding_digest,record_digest)
 SELECT tenant_id,substring(digest for 16),'identity.session.issue',user_id,session_id,family_id,digest,digest
 FROM session_store.sessions`); err != nil {
		t.Fatal("seed original retained issuance history before native payload cleanup", err)
	}
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, subject, cascade)
	noSessionsCascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	seedDisposedUpdateRecoveryAdmission(t, ctx, pool, tenant, directoryOnly, noSessionsCascade)
	contract := kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{0x71}}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.user_anonymize_consumers
 (tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 SELECT $1,id,1,1,'identity/session/valkey',1,$4 FROM unnest(ARRAY[$2::text,$3::text]) id`,
		tenant, string(cascade), string(noSessionsCascade), contract.Fingerprint[:]); err != nil {
		t.Fatal("seed the distinct selected native cache consumer", err)
	}
	setHold := func(held bool) {
		t.Helper()
		if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=$3,legal_hold_version=legal_hold_version+1,privacy_epoch=privacy_epoch+CASE WHEN $3 THEN 1 ELSE 0 END
 WHERE tenant_id=$1 AND user_id=$2`, tenant, subject, held); err != nil {
			t.Fatal(err)
		}
	}
	setHold(true)
	repository := Config{Schema: "session_store", MaximumDuration: 4 * time.Second}
	reader, err := NewAnonymizedSessionCacheTargetReader(pool, repository, contract, 7)
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 1}
	if err := reader.CheckReady(ctx); err == nil {
		t.Fatal("missing physical issuance index must refuse readiness")
	}
	if got, err := reader.ReadPage(ctx, scope, "", 2); err == nil || len(got.SessionIDs) != 0 || got.HasMore || got.NextAfter != "" {
		t.Fatal("missing selected history returned a plausible empty page", err)
	}
	applySessionCompletionFixtureMigrations(t, ctx, pool, []migrations.Source{
		UserAnonymizeCacheTargetMigrationSource{Schema: "session_store", Version: 184},
	})
	if err := reader.CheckReady(ctx); err != nil {
		t.Fatal("actual indexed issuance history must satisfy readiness", err)
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER INDEX session_store.session_issuances_subject_order RENAME TO correct_subject_index;
 CREATE INDEX session_issuances_subject_order ON session_store.session_issuances(tenant_id,session_id,user_id)`); err != nil {
		t.Fatal("install a deliberately misordered disposable index", err)
	}
	if err := reader.CheckReady(ctx); err == nil {
		t.Fatal("an index name is not proof of the required subject ordering")
	}
	if _, err := pool.Raw().Exec(ctx, `ALTER INDEX session_store.session_issuances_subject_order RENAME TO incorrect_subject_index;
 ALTER INDEX session_store.correct_subject_index RENAME TO session_issuances_subject_order`); err != nil {
		t.Fatal("restore the exact native index", err)
	}
	emptyScope := kernel.UserAnonymizeCascadeScope{TenantID: tenant, UserID: directoryOnly, CascadeID: noSessionsCascade, Generation: 1}
	if got, err := reader.ReadPage(ctx, emptyScope, "", 2); err != nil || len(got.SessionIDs) != 0 || got.HasMore || got.NextAfter != "" {
		t.Fatal("a valid directory-only subject must produce an ordinary empty page", err)
	}
	assertPages := func() {
		t.Helper()
		first, err := reader.ReadPage(ctx, scope, "", 2)
		if err != nil || !slices.Equal(first.SessionIDs, ids[:2]) || !first.HasMore || first.NextAfter != ids[1] {
			t.Fatal("first page must retain only the original two session IDs", err)
		}
		second, err := reader.ReadPage(ctx, scope, first.NextAfter, 2)
		if err != nil || !slices.Equal(second.SessionIDs, ids[2:]) || second.HasMore || second.NextAfter != "" {
			t.Fatal("second page must retain the final exact session ID", err)
		}
	}
	assertPages() // Legal retention cannot postpone authority invalidation.
	for _, mismatch := range []kernel.UserAnonymizeCascadeScope{
		{TenantID: "other-cache-tenant", UserID: subject, CascadeID: cascade, Generation: 1},
		{TenantID: tenant, UserID: "neighbor", CascadeID: cascade, Generation: 1},
		{TenantID: tenant, UserID: subject, CascadeID: cascade, Generation: 2},
	} {
		if got, err := reader.ReadPage(ctx, mismatch, "", 2); err == nil || len(got.SessionIDs) != 0 || got.HasMore || got.NextAfter != "" {
			t.Fatal("an unrelated or stale scope returned cache targets", err)
		}
	}
	setHold(false)
	var fingerprint [32]byte
	for i := range fingerprint {
		fingerprint[i] = 0x41
	}
	cleaner, err := NewAnonymizedSessionPayloadCleaner(pool, repository, kernel.StatusConsumerContract{Version: 1, Fingerprint: fingerprint}, 7)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cleaner.Sweep(ctx, scope, 3); err != nil || got.Removed != 3 || got.State != SessionPayloadsDrained {
		t.Fatal("native session payload cleanup did not remove three original records", err)
	}
	assertPages()
	var own, unrelated int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FILTER(WHERE tenant_id=$1 AND user_id=$2),count(*) FILTER(WHERE tenant_id<>$1 OR user_id<>$2)
 FROM session_store.sessions`, tenant, subject).Scan(&own, &unrelated); err != nil || own != 0 || unrelated != 2 {
		t.Fatal("reader or cleanup affected unrelated payload state", err)
	}
}
