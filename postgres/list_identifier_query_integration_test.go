//go:build integration

package postgres

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// Opt-in query-change evidence, not a per-PR performance threshold. It uses
// only the same exact task-owned cluster fence as ordinary storage integration.
func TestUserListExactUsernameQueryEvidence(t *testing.T) {
	if os.Getenv("IDENTITY_POSTGRES_USERNAME_QUERY_EVIDENCE") != "1" {
		t.Skip("explicit isolated query-evidence selection required")
	}
	ctx, pool, _ := newAccountAuthorityStore(t)
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'query-dense','user-'||g,CASE WHEN g%10=0 THEN 'suspended' ELSE 'active' END,1 FROM generate_series(1,50000) g;
INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'query-other-'||(g/500),'user-'||g,'active',1 FROM generate_series(1,50000) g;
INSERT INTO identity.users(tenant_id,user_id,status,version)
 SELECT 'query-sparse','user-'||g,'active',1 FROM generate_series(1,10) g;
INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version)
 SELECT tenant_id,user_id,'name-'||user_id,'username','synthetic_'||user_id,1,1,1 FROM identity.users WHERE tenant_id LIKE 'query-%';
ANALYZE identity.users; ANALYZE identity.identifiers`); err != nil {
		t.Fatal(err)
	}
	var version string
	if err := pool.Raw().QueryRow(ctx, "SELECT version()").Scan(&version); err != nil {
		t.Fatal(err)
	}
	t.Log(version)
	t.Log("synthetic users/identifiers:100010; dense tenant:50000 (90% active); sparse tenant:10; other tenants:101/50000; warmed sequential samples, no concurrent load")
	var indexes string
	if err := pool.Raw().QueryRow(ctx, `SELECT string_agg(indexdef,E'\n' ORDER BY indexname) FROM pg_indexes WHERE schemaname='identity' AND tablename IN ('users','identifiers')`).Scan(&indexes); err != nil {
		t.Fatal(err)
	}
	t.Log(indexes)
	conn, err := pool.Raw().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := conn.Conn().Prepare(ctx, "canonical_username_query_evidence", listExactUsernameSQL)
	conn.Release()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("actual SQL: %s; prepared parameter OIDs:%v", listExactUsernameSQL, prepared.ParamOIDs)

	trace := &usernameListQueryTrace{}
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 1, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = pool.Raw().Config().ConnConfig.Database
		config.ConnConfig.Tracer = trace
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := traced.Close(bounded); err != nil {
			t.Error("traced pool cleanup failed")
		}
	})
	repo, err := NewRepository(traced, Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, tenant, key, want string }{
		{"dense match", "query-dense", "synthetic_user-25001", "user-25001"},
		{"sparse match", "query-sparse", "synthetic_user-7", "user-7"},
		{"dense missing", "query-dense", "synthetic_missing", ""},
		{"sparse missing", "query-sparse", "synthetic_missing", ""},
		{"status miss", "query-dense", "synthetic_user-25000", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []any{tc.tenant, string(identity.IdentifierUsername), tc.key, []string{"active"}}
			var plan string
			if err := pool.Raw().QueryRow(ctx, "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "+listExactUsernameSQL, args...).Scan(&plan); err != nil {
				t.Fatal(err)
			}
			t.Log(plan)
			selectTimes, operationTimes := make([]time.Duration, 0, 9), make([]time.Duration, 0, 9)
			for range 9 {
				started := time.Now()
				var id, status, version string
				err := pool.Raw().QueryRow(ctx, listExactUsernameSQL, args...).Scan(&id, &status, &version)
				selectTimes = append(selectTimes, time.Since(started))
				if tc.want == "" {
					if !errors.Is(err, pgx.ErrNoRows) {
						t.Fatal("exact statement did not return no match", err)
					}
				} else if err != nil || id != tc.want {
					t.Fatal("exact statement returned wrong synthetic record", err)
				}
				trace.take()
				started = time.Now()
				page, err := repo.List(ctx, identity.ListUsersQuery{TenantID: identity.TenantID(tc.tenant), Limit: 1, ExpiresAt: time.Now().Add(time.Minute), Filters: identity.UserListFilters{Statuses: []identity.Status{identity.StatusActive}, IdentifierKind: identity.IdentifierUsername, CanonicalIdentifier: tc.key}})
				operationTimes = append(operationTimes, time.Since(started))
				if err != nil || page.Next != (identity.Cursor{}) || (tc.want == "" && len(page.Users) != 0) || (tc.want != "" && (len(page.Users) != 1 || string(page.Users[0].ID) != tc.want)) {
					t.Fatal("owning operation changed the exact result", err)
				}
				queries, types := trace.take()
				if len(queries) != 4 || queries[0] != "begin" || !strings.Contains(queries[1], "clock_timestamp") || queries[2] != listExactUsernameSQL || queries[3] != "commit" || types != "string,string,string,[]string" {
					t.Fatalf("unexpected owning operation SQL/binding shape: %v / %s", queries, types)
				}
			}
			slices.Sort(selectTimes)
			slices.Sort(operationTimes)
			t.Logf("9 warmed native samples; SELECT median:%s max:%s; complete List median:%s max:%s; statements:4; bound types:string,string,string,[]string", selectTimes[4], selectTimes[8], operationTimes[4], operationTimes[8])
		})
	}
}

type usernameListQueryTrace struct {
	mu      sync.Mutex
	queries []string
	types   string
}

func (trace *usernameListQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.queries = append(trace.queries, data.SQL)
	if data.SQL == listExactUsernameSQL {
		types := make([]string, len(data.Args))
		for i, arg := range data.Args {
			types[i] = fmt.Sprintf("%T", arg)
		}
		trace.types = strings.Join(types, ",")
	}
	return ctx
}

func (*usernameListQueryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (trace *usernameListQueryTrace) take() ([]string, string) {
	trace.mu.Lock()
	defer trace.mu.Unlock()
	queries, types := trace.queries, trace.types
	trace.queries, trace.types = nil, ""
	return queries, types
}
