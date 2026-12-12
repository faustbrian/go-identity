//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// The caller owns the admitted finite transaction and rollback-only native
// corpus. This probe measures only the installed retained-record page seek;
// it neither creates fixtures nor treats synthetic custody as committed signin.
func probeUserAnonymizeSigninRecordOriginPagePlan(t *testing.T, ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	if ctx == nil || tx == nil {
		t.Fatal("signin-origin plan probe requires the borrowed finite native transaction")
	}
	if _, finite := ctx.Deadline(); !finite {
		t.Fatal("signin-origin plan probe requires a finite context")
	}
	description, err := tx.Prepare(ctx, "", userAnonymizeSigninRecordOriginsSQL)
	if err != nil || len(description.ParamOIDs) != 4 || description.ParamOIDs[2] != pgtype.ByteaOID {
		t.Fatal("exact signin-origin page SQL did not retain its native binary cursor binding")
	}
	// Obtain the seventeenth retained command from the end through the same
	// native index: the exclusive production cursor must then return sixteen.
	// This setup selects only a command ID, never any proof bytes, without
	// coupling the cursor to the corpus's synthetic numeric range.
	var nearEnd []byte
	if err := tx.QueryRow(ctx, `SELECT command_id FROM identity_password.signin_records
 WHERE tenant_id=$1 AND user_id=$2 AND record IS NOT NULL
 ORDER BY command_id DESC LIMIT 1 OFFSET 16`, string(scope.TenantID), string(scope.UserID)).Scan(&nearEnd); err != nil || len(nearEnd) != 16 {
		t.Fatal("populated retained native corpus did not supply the bounded tail cursor")
	}
	t.Logf("exact signin-origin page SQL=%s; Go bindings string,string,[]byte,int32; parameter OIDs=%v; no planner overrides",
		userAnonymizeSigninRecordOriginsSQL, description.ParamOIDs)
	for _, test := range []struct {
		name   string
		cursor []byte
		rows   float64
	}{
		{"first", []byte{}, 33},
		{"near_end", nearEnd, 16},
	} {
		args := []any{string(scope.TenantID), string(scope.UserID), test.cursor, int32(33)}
		codecs := pgtype.NewMap()
		for i, arg := range args {
			if _, err := codecs.Encode(description.ParamOIDs[i], pgtype.BinaryFormatCode, arg, nil); err != nil {
				t.Fatal("signin-origin production argument does not encode using its native parameter type")
			}
		}
		for sample := range 4 {
			started := time.Now()
			var wire []byte
			if err := tx.QueryRow(ctx, `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) `+userAnonymizeSigninRecordOriginsSQL, args...).Scan(&wire); err != nil {
				t.Fatal("measure the exact native signin-origin page seek")
			}
			elapsed := time.Since(started)
			var plans []struct {
				Plan          signinRecordOriginPagePlan
				ExecutionTime float64 `json:"Execution Time"`
				PlanningTime  float64 `json:"Planning Time"`
			}
			err := json.Unmarshal(wire, &plans)
			clear(wire)
			if err != nil || len(plans) != 1 {
				t.Fatal("decode the measured native signin-origin page plan")
			}
			root := plans[0].Plan
			if !root.boundedOrderedSeek(test.rows) {
				t.Logf("signin_origin_page=%s root=%s returned=%g loops=%g children=%d", test.name, root.Node, root.Rows, root.Loops, len(root.Plans))
				if len(root.Plans) == 1 {
					seek := root.Plans[0]
					t.Logf("scan=%s index=%s direction=%s visible_candidates=%g loops=%g filtered=%g rechecked=%g",
						seek.Node, seek.Index, seek.Direction, seek.Rows, seek.Loops, seek.Removed, seek.Rechecked)
				}
				t.Fatal("native signin-origin page did not use an ordered exact retained-index seek bounded to 33 rows")
			}
			if sample != 0 {
				seek := root.Plans[0]
				t.Logf("signin_origin_page=%s sample=%d returned=%g visible_candidates=%g loops=%g filtered=%g rechecked=%g heap_fetches=%g; scan=%s direction=%s; shared hit=%d read=%d; server=%gms planning=%gms client=%s; rollback-only",
					test.name, sample, root.Rows, seek.Rows+seek.Removed+seek.Rechecked, seek.Loops, seek.Removed, seek.Rechecked,
					seek.HeapFetches, seek.Node, seek.Direction, root.SharedHits, root.SharedReads, plans[0].ExecutionTime, plans[0].PlanningTime, elapsed)
			}
		}
	}
	t.Log("New native page SQL has no predecessor timing baseline. One warmup and three warm samples per page reuse the caller's populated native corpus and installed index; no proof bytes or raw bindings are logged. Visible candidate counts do not enumerate invisible MVCC index entries. Measurements exclude setup, admission, pool acquisition, contention and commit, and do not establish production-scale throughput or index-build cost.")
}

type signinRecordOriginPagePlan struct {
	Node        string                       `json:"Node Type"`
	Relation    string                       `json:"Relation Name"`
	Index       string                       `json:"Index Name"`
	Condition   string                       `json:"Index Cond"`
	Direction   string                       `json:"Scan Direction"`
	Rows        float64                      `json:"Actual Rows"`
	Loops       float64                      `json:"Actual Loops"`
	Removed     float64                      `json:"Rows Removed by Filter"`
	Rechecked   float64                      `json:"Rows Removed by Index Recheck"`
	HeapFetches float64                      `json:"Heap Fetches"`
	SharedHits  int                          `json:"Shared Hit Blocks"`
	SharedReads int                          `json:"Shared Read Blocks"`
	Plans       []signinRecordOriginPagePlan `json:"Plans"`
}

func (p signinRecordOriginPagePlan) boundedOrderedSeek(expected float64) bool {
	if p.Node != "Limit" || p.Rows != expected || p.Loops != 1 || p.Removed != 0 || p.Rechecked != 0 || len(p.Plans) != 1 {
		return false
	}
	seek := p.Plans[0]
	return (seek.Node == "Index Scan" || seek.Node == "Index Only Scan") && seek.Direction == "Forward" &&
		seek.Relation == "signin_records" && seek.Index == "signin_records_user_anonymize_origins" &&
		strings.Contains(seek.Condition, "tenant_id") && strings.Contains(seek.Condition, "user_id") && strings.Contains(seek.Condition, "command_id >") &&
		seek.Rows == expected && seek.Rows <= 33 && seek.Loops == 1 && seek.Removed == 0 && seek.Rechecked == 0 && len(seek.Plans) == 0
}
