//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Measure only the new selected request statements inside the existing output
// proof. The completion helper supplies 4000 journal/claim/replacement rows;
// this borrowed transaction adds dense retained grants and rolls them back.
func probeEmailOTPResetRequestOutputQueries(t *testing.T, ctx context.Context, pool *database.Pool, scope UserAnonymizeCascadeScope, original identity.CommandID, selection UserAnonymizePasswordResetCompletionOutputSelection) {
	t.Helper()
	key, _ := base64.RawURLEncoding.DecodeString(string(original))
	corpus, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rollbackPreparation(corpus)
	if _, err := corpus.Exec(ctx, `SET LOCAL statement_timeout='3s'; SET LOCAL lock_timeout='1s';
INSERT INTO public.capability_identity_one_use
 (tenant_id,purpose,replay_key_version,replay_digest,capability_id,origin_command_id,origin_fingerprint,origin_generation,subject_id)
SELECT $1,'identity.otp.password-reset',1,decode(lpad(to_hex(n),64,'0'),'hex'),'selected-plan-grant-'||n,
 rtrim(translate(encode(decode('f3'||lpad(to_hex(n),30,'0'),'hex'),'base64'),'+/','-_'),'='),
 decode(repeat('01',32),'hex'),1,$2 FROM generate_series(1,4000) n;
ANALYZE public.capability_identity_one_use; ANALYZE identity.identity_command_id_claims;`, pgx.QueryExecModeSimpleProtocol, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("populate retained selected origin point-query corpus", err)
	}
	var engine string
	var grants int
	if err := corpus.QueryRow(ctx, `SELECT version(),count(*) FROM public.capability_identity_one_use`).Scan(&engine, &grants); err != nil || grants != 4002 {
		t.Fatal("unexpected selected grant corpus", grants, err)
	}
	t.Logf("engine=%s selected_request_grant_corpus=%d; 4000 dense same-subject grants plus selected and ordinary originals; actual driver bindings string/bytea; ordinary planner; discarded warmup and three warm rollback samples; no cold-cache, concurrent-load, commit-durability or production-throughput claim", engine, grants)

	// EXPLAIN cannot expose trigger subplans. Keep the actual selected grant
	// statement and substitute only its typed OLD/local bindings for inspection.
	expansion, err := emailOTPResetOutputExpansion()
	if err != nil {
		t.Fatal(err)
	}
	_, tail, found := strings.Cut(expansion, "FOR origin IN SELECT c.origin_fingerprint,c.origin_generation")
	if !found {
		t.Fatal("selected retained grant statement missing")
	}
	grant, _, found := strings.Cut("SELECT c.origin_fingerprint,c.origin_generation"+tail, "\n LOOP")
	if !found {
		t.Fatal("selected retained grant statement unterminated")
	}
	grant = strings.NewReplacer("OLD.tenant_id", "$1::text", "OLD.command_id", "$2::bytea", "admitted_user", "$3::text").Replace(grant)
	generation := strconv.FormatUint(scope.Generation, 10)
	for _, query := range []struct {
		name, sql string
		args      []any
		write     bool
	}{
		{"claim-plan", readEmailOTPResetRequestOutputOriginSQL, []any{string(scope.TenantID), key}, false},
		{"point-lock", lockUserAnonymizeEmailOTPResetRequestOutputSQL, []any{string(scope.TenantID), key, string(scope.UserID)}, false},
		{"guarded-update", eraseUserAnonymizeEmailOTPResetRequestOutputSQL, []any{string(scope.TenantID), key, string(scope.CascadeID), generation}, true},
		{"trigger-grant", grant, []any{string(scope.TenantID), key, string(scope.UserID)}, false},
	} {
		for _, matched := range []bool{true, false} {
			args := append([]any(nil), query.args...)
			want := 1
			if !matched {
				args[0], want = "selected-output-missing-tenant", 0
			}
			for sample := range 4 {
				tx, err := corpus.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = rollbackPreparation(tx) })
				if query.write {
					admission, err := LockUserAnonymizeConsumerAdmission(ctx, tx, scope, UserAnonymizeConsumerSelection{ID: passwordOutputConsumer, Contract: selection.Contract, RetentionPolicyVersion: selection.RetentionPolicyVersion})
					if err != nil || admission.Held {
						t.Fatal("selected update lost original admission", err)
					}
				}
				started := time.Now()
				var wire []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+query.sql, args...).Scan(&wire); err != nil {
					t.Fatal("selected point-query plan", query.name, err)
				}
				elapsed := time.Since(started)
				var plans []scimStandaloneMappingPlan
				if json.Unmarshal(wire, &plans) != nil || len(plans) != 1 {
					t.Fatal("invalid selected point-query plan")
				}
				assertPhoneResetRequestOutputQueryBound(t, plans[0].Plan)
				if !query.write && plans[0].Plan.ActualRows*plans[0].Plan.ActualLoops != float64(want) {
					t.Fatal("selected query returned another original", query.name)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				if sample > 0 {
					t.Logf("selected-request query=%s matched=%t sample=%d SQL=%s Go_bindings=%T,%T server_ms=%g client_explain=%s root_shared_buffers=%g plan=%s", query.name, matched, sample, query.sql, args[0], args[1], plans[0].ExecutionTime, elapsed, plans[0].Plan.SharedHits+plans[0].Plan.SharedReads, wire)
				}
			}
		}
	}
	var intact bool
	if err := corpus.QueryRow(ctx, `SELECT preparation_ciphertext IS NOT NULL AND preparation_ciphertext_generation=2
 AND password_reset_request_output_erased_cascade_id IS NULL FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.otp.send'`, string(scope.TenantID), key).Scan(&intact); err != nil || !intact {
		t.Fatal("rollback samples changed the original output", err)
	}
}
