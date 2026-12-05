//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestUserAnonymizeMaterialQueriesAtScale(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize material plans", func(t *testing.T, ctx context.Context, pool *database.Pool, _ *SignupService, _ SignupConfig, _ *keyring.Provider, _ func(string, byte) password.SignupRequest) {
		history, err := (UserAnonymizeMaterialMigrationSource{Base: MigrationSource{}, AddVersion: 400, ValidateVersion: 401, CutoverVersion: 402}).Load(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, step := range history {
			if step.Version() >= 400 {
				if _, err := pool.Raw().Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install the owned material disposition", err)
				}
			}
		}
		if _, err := pool.Raw().Exec(ctx, `WITH users AS (
 INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT CASE WHEN g<=8192 THEN 'material-plan-dense' ELSE 'material-plan-sparse' END,
 'material-plan-'||g,'active',1 FROM generate_series(1,8256) g RETURNING tenant_id,user_id
), refs AS (
 INSERT INTO identity.credential_references(tenant_id,user_id,credential_id,kind,owner,version,enabled)
 SELECT tenant_id,user_id,'password',1,'identity/password',1,true FROM users RETURNING tenant_id,user_id,credential_id
)
INSERT INTO identity_password.credentials(tenant_id,user_id,credential_id,version,algorithm,encoded_hash)
 SELECT tenant_id,user_id,credential_id,1,'bcrypt','synthetic-plan-material' FROM refs;
ANALYZE identity_password.credentials;
ANALYZE identity.credential_references`); err != nil {
			t.Fatal("populate exact native point-query relations", err)
		}
		cascade, err := identity.NewCascadeID()
		if err != nil {
			t.Fatal(err)
		}
		fingerprint := [32]byte{1}
		const dense, subject = "material-plan-dense", "material-plan-6000"
		for _, test := range []struct {
			name, query string
			args        []any
			rows        float64
			reference   bool
		}{
			{"lock present", lockUserAnonymizeMaterialSQL, []any{dense, subject}, 1, true},
			{"lock absent in tenant", lockUserAnonymizeMaterialSQL, []any{"material-plan-sparse", subject}, 0, false},
			{"erase present", eraseUserAnonymizeMaterialSQL, []any{dense, subject, "password", "1", string(cascade), "1", uint32(1), fingerprint[:], "7"}, 1, false},
			{"erase absent in tenant", eraseUserAnonymizeMaterialSQL, []any{"material-plan-sparse", subject, "password", "1", string(cascade), "1", uint32(1), fingerprint[:], "7"}, 0, false},
		} {
			t.Run(test.name, func(t *testing.T) {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='2s'; SET LOCAL lock_timeout='1s'`); err != nil {
					t.Fatal(err)
				}
				var raw []byte
				if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+test.query, test.args...).Scan(&raw); err != nil {
					t.Fatal("measure the exact native SQL and bindings", err)
				}
				var plans []struct{ Plan userAnonymizeMaterialPlan }
				if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 {
					t.Fatal("decode the native query plan", err)
				}
				root := plans[0].Plan
				checked, ok := root.point("credentials_pkey")
				if !ok || checked != test.rows {
					t.Fatal("material lookup must be bounded by exact tenant and subject", checked, ok)
				}
				if test.reference {
					if checked, ok := root.point("credential_references_pkey"); !ok || checked != 1 {
						t.Fatal("joined reference must use its exact key", checked, ok)
					}
				}
				if root.SharedHit+root.SharedRead > 64 {
					t.Fatal("point operation exceeded the populated fixture's buffer bound", root.SharedHit, root.SharedRead)
				}
				t.Logf("material rows=%g shared hit=%d read=%d; 8256 credential rows", checked, root.SharedHit, root.SharedRead)
			})
		}
		var intact bool
		if err := pool.Raw().QueryRow(ctx, `SELECT encoded_hash IS NOT NULL FROM identity_password.credentials WHERE tenant_id=$1 AND user_id=$2`, dense, subject).Scan(&intact); err != nil || !intact {
			t.Fatal("rollback-isolated plan sampling altered retained material", err)
		}
	})
}

type userAnonymizeMaterialPlan struct {
	IndexName  string                      `json:"Index Name"`
	IndexCond  string                      `json:"Index Cond"`
	ActualRows float64                     `json:"Actual Rows"`
	SharedHit  int                         `json:"Shared Hit Blocks"`
	SharedRead int                         `json:"Shared Read Blocks"`
	Plans      []userAnonymizeMaterialPlan `json:"Plans"`
}

func (p userAnonymizeMaterialPlan) point(index string) (float64, bool) {
	if p.IndexName == index && strings.Contains(p.IndexCond, "tenant_id") && strings.Contains(p.IndexCond, "user_id") {
		return p.ActualRows, true
	}
	for _, child := range p.Plans {
		if rows, ok := child.point(index); ok {
			return rows, true
		}
	}
	return 0, false
}
