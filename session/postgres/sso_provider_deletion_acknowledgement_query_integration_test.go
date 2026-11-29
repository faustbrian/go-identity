//go:build integration

package postgres

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestSSOProviderDeletionAcknowledgementQueriesAtScale(t *testing.T) {
	ctx, pool, _ := anonymousSessionDatabase(t)
	history, err := (SSOProviderDeletionAcknowledgementMigrationSource{Schema: "session_store", Version: 100}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, history[0].UpSQL()); err != nil {
		t.Fatal("install the acknowledgement schema without SSO storage", err)
	}
	// These rows exercise the physical plan and constraints only. The genuine
	// SSO test verifies the signed bytes and native command transaction.
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims
 (command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT substring(sha256(convert_to('ack-command-'||n,'UTF8')) FROM 1 FOR 16),
 'guest-tenant','identity.sso.provider-deletion.session-ack',sha256(convert_to(n::text,'UTF8')),1,decode('01','hex')
 FROM generate_series(1,12000) n;
 INSERT INTO identity.commands(command_id,tenant_id,purpose)
 SELECT command_id,tenant_id,purpose FROM identity.identity_command_id_claims;
 INSERT INTO session_store.sso_provider_deletion_acknowledgements
 (tenant_id,organization_id,provider_id,cascade_id,generation,command_id,sp_revision,occurred_at,key_version,acknowledgement)
 SELECT 'guest-tenant','one-org','one-provider',substring(sha256(convert_to('ack-cascade-'||n,'UTF8')) FROM 1 FOR 16),1,
 substring(sha256(convert_to('ack-command-'||n,'UTF8')) FROM 1 FOR 16),1,clock_timestamp(),1,decode('01','hex')
 FROM generate_series(1,12000) n;
 ANALYZE session_store.sso_provider_deletion_acknowledgements`); err != nil {
		t.Fatal("populate exact session acknowledgement rows and existing command links", err)
	}
	r, err := NewRepository(pool, Config{Schema: "session_store", MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	cascade := sha256.Sum256([]byte("ack-cascade-9000"))
	for _, lock := range []string{"", " FOR SHARE"} {
		sql := r.ssoProviderDeletionAcknowledgementSelect() + lock
		args := []any{"guest-tenant", "one-org", "one-provider", cascade[:16], "1"}
		var plan []byte
		if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+sql, args...).Scan(&plan); err != nil {
			t.Fatal("measure exact stored receipt lookup", err)
		}
		var result []struct {
			Plan adminRevokePairQueryPlan
		}
		if err := json.Unmarshal(plan, &result); err != nil || len(result) != 1 || result[0].Plan.ActualRows != 1 {
			t.Fatal("lookup must return one exact receipt", err)
		}
		point := result[0].Plan
		if lock != "" {
			if point.NodeType != "LockRows" || len(point.Plans) != 1 {
				t.Fatal("recovery did not retain its exact row lock")
			}
			point = point.Plans[0]
		}
		if point.NodeType != "Index Scan" || point.Relation != "sso_provider_deletion_acknowledgements" ||
			!strings.Contains(point.IndexCondition, "tenant_id") || !strings.Contains(point.IndexCondition, "cascade_id") ||
			!strings.Contains(point.IndexCondition, "generation") || point.SharedHitBlocks+point.SharedReadBlocks > 32 {
			t.Fatal("receipt read lost its bounded primary-key probe", point)
		}
		var row storedSSOProviderDeletionAcknowledgement
		if err := row.scan(pool.Raw().QueryRow(ctx, sql, args...)); err != nil || row.sp != 1 || row.idp != nil {
			t.Fatal("read exact stored receipt with an inapplicable IdP stream", err)
		}
		args[1] = "different-org"
		if err := row.scan(pool.Raw().QueryRow(ctx, sql, args...)); !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal("mismatched scope disclosed a stored receipt", err)
		}
		t.Logf("12000 rows, share_lock=%t, exact_plan=%s", lock != "", plan)
	}
	for _, guard := range []string{
		`UPDATE session_store.sso_provider_deletion_acknowledgements SET sp_revision=2 WHERE cascade_id=$1`,
		`DELETE FROM session_store.sso_provider_deletion_acknowledgements WHERE cascade_id=$1`,
	} {
		var violation *pgconn.PgError
		_, err := pool.Raw().Exec(ctx, guard, cascade[:16])
		if !errors.As(err, &violation) || violation.Code != "23514" || violation.ConstraintName != "sso_provider_deletion_acknowledgement_guard" {
			t.Fatal("terminal acknowledgement was not protected by its immutable guard", err)
		}
	}
}
