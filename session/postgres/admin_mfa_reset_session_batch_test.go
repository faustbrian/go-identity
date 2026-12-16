//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestAdminMFAResetSessionBatchArgumentsRetainExactVersionsAndClosedScalarShape(t *testing.T) {
	rows := []adminMFAResetSessionRow{{ID: `a"quoted`, Version: 1}, {ID: `z\escaped`, Version: math.MaxUint64}}
	args, err := adminMFAResetSessionBatchArguments("tenant", "target", rows)
	if err != nil || len(args) != 3 || args[0] != "tenant" || args[1] != "target" {
		t.Fatal("exact native batch scope lost", err)
	}
	wire, ok := args[2].(string)
	if !ok {
		t.Fatal("Work batch argument must be a closed scalar string")
	}
	var decoded []struct {
		ID      string `json:"session_id"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal([]byte(wire), &decoded); err != nil || len(decoded) != 2 || decoded[0].ID != rows[0].ID || decoded[1].ID != rows[1].ID || decoded[1].Version != "18446744073709551615" {
		t.Fatal("batch JSON rounded version or changed exact escaped ID", err)
	}
	rows[1].Version = 2
	if strings.Contains(wire, `"version":"2"`) {
		t.Fatal("batch retained caller-mutable row state")
	}
}

func TestAdminMFAResetSessionBatchArgumentsRejectIncompleteAmbiguousOrUnboundedSets(t *testing.T) {
	for name, rows := range map[string][]adminMFAResetSessionRow{
		"empty":        nil,
		"overflow":     make([]adminMFAResetSessionRow, adminMFAResetSessionBatchSize+1),
		"duplicate":    {{ID: "a", Version: 1}, {ID: "a", Version: 2}},
		"unordered":    {{ID: "z", Version: 1}, {ID: "a", Version: 1}},
		"zero version": {{ID: "a", Version: 0}},
		"malformed ID": {{ID: "a\n", Version: 1}},
	} {
		t.Run(name, func(t *testing.T) {
			if args, err := adminMFAResetSessionBatchArguments("tenant", "target", rows); err == nil || args != nil {
				t.Fatal("invalid batch produced executable arguments")
			}
		})
	}
	valid := make([]adminMFAResetSessionRow, adminMFAResetSessionBatchSize)
	for i := range valid {
		valid[i] = adminMFAResetSessionRow{ID: fmt.Sprintf("session-%02d", i), Version: math.MaxUint64}
	}
	if _, err := adminMFAResetSessionBatchArguments("tenant", "target", valid); err != nil {
		t.Fatal("full bounded batch rejected", err)
	}
	for _, scope := range [][2]string{{"", "target"}, {"tenant", ""}} {
		if _, err := adminMFAResetSessionBatchArguments(identity.TenantID(scope[0]), identity.UserID(scope[1]), valid); err == nil {
			t.Fatal("unscoped batch accepted")
		}
	}
}

func TestAdminMFAResetSessionBatchRequiresEveryExactRowBeforeContinuing(t *testing.T) {
	for _, count := range []int{1, adminMFAResetSessionBatchSize} {
		if err := adminMFAResetSessionBatchResult(count, int64(count)); err != nil {
			t.Fatal("complete batch rejected", err)
		}
		for _, affected := range []int64{0, int64(count) - 1, int64(count) + 1} {
			if err := adminMFAResetSessionBatchResult(count, affected); err == nil {
				t.Fatal("partial or excessive CAS count could commit")
			}
		}
	}
	if err := adminMFAResetSessionBatchResult(0, 0); err == nil {
		t.Fatal("empty operation must skip SQL, not certify an empty statement")
	}
}

// Called only by the actual local PG integration fixture, with its independent
// target control still active. This is native SQL rollback evidence, not a second
// reset executor or a fake Work. Parent owns actual same-Work reset acceptance.
func testAdminMFAResetSessionBatchRollback(t *testing.T, ctx context.Context, pool *database.Pool, config Config, original session.Session) {
	t.Helper()
	s, err := original.Bindings()
	if err != nil || original.MFAAuthentication() != (session.MFAAuthentication{}) || !validSchema(config.Schema) {
		t.Fatal("active native independent target control required", err)
	}
	schema := pgx.Identifier{config.Schema}.Sanitize()
	var before string
	if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(s)::text FROM `+schema+`.sessions s WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3 AND state='active'`, string(s.TenantID), string(s.UserID), s.SessionID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	peer := s
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	peer.SessionID, peer.FamilyID = string(id), string(id)
	peer.Version, peer.FamilyVersion = 1, 1
	peer.Lookup.Sum = sha256.Sum256([]byte(peer.SessionID))
	a, _ := peer.Authority.Bindings()
	keys, err := SessionAuthorityKeys(peer.TenantID, peer.UserID, peer.FamilyID, peer.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	a.Session = session.AuthorityBinding{ScopeKey: keys.Session, Version: 1}
	a.SessionFamily = session.AuthorityBinding{ScopeKey: keys.Family, Version: 1}
	peer.Authority, err = session.NewAuthoritySnapshot(a)
	if err != nil {
		t.Fatal(err)
	}
	record, err := session.NewSession(peer)
	if err != nil {
		t.Fatal(err)
	}
	wire, expiry, err := encodeRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO `+schema+`.families(tenant_id,user_id,family_id,version,state,issued_at) VALUES($1,$2,$3,1,'active',$4)`, string(s.TenantID), string(s.UserID), peer.FamilyID, peer.IssuedAt.UTC().Format(storedTimeLayout)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO `+schema+`.sessions(tenant_id,user_id,session_id,family_id,version,family_version,state,digest_version,digest,expires_at,record) VALUES($1,$2,$3,$4,1,1,'active',$5,$6,$7,$8)`, string(s.TenantID), string(s.UserID), peer.SessionID, peer.FamilyID, int64(peer.Lookup.KeyVersion), peer.Lookup.Sum[:], expiry, wire); err != nil {
		t.Fatal(err)
	}
	requested := []adminMFAResetSessionRow{{ID: s.SessionID, Version: s.Version}, {ID: peer.SessionID, Version: 2}}
	slices.SortFunc(requested, func(a, b adminMFAResetSessionRow) int { return strings.Compare(a.ID, b.ID) })
	args, err := adminMFAResetSessionBatchArguments(s.TenantID, s.UserID, requested)
	if err != nil {
		t.Fatal(err)
	}
	// Foreign target scope is not widened even with a matching session ID.
	foreign := slices.Clone(args)
	foreign[1] = "batch-foreign-owner"
	rows, err := accountSetWorkPlanQuery(ctx, tx, adminMFAResetSessionBatchSQL(schema), foreign...)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		t.Fatal("batch UPDATE returned data")
	}
	count, rowErr := rows.CommandTag().RowsAffected(), rows.Err()
	rows.Close()
	if rowErr != nil || count != 0 || adminMFAResetSessionBatchResult(len(requested), count) == nil {
		t.Fatal("foreign owner batch changed sessions or passed exact-count gate", rowErr, count)
	}
	rows, err = accountSetWorkPlanQuery(ctx, tx, adminMFAResetSessionBatchSQL(schema), args...)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		t.Fatal("batch UPDATE returned data")
	}
	count, rowErr = rows.CommandTag().RowsAffected(), rows.Err()
	rows.Close()
	if rowErr != nil || count != 1 || adminMFAResetSessionBatchResult(len(requested), count) == nil {
		t.Fatal("mixed stale batch did not reject its staged subset", rowErr, count)
	}
	var state, version string
	if err := tx.QueryRow(ctx, `SELECT state,version::text FROM `+schema+`.sessions WHERE tenant_id=$1 AND session_id=$2`, string(s.TenantID), s.SessionID).Scan(&state, &version); err != nil || state != "revoked" || version != strconv.FormatUint(s.Version, 10) {
		t.Fatal("oracle did not stage the exact matching original row", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := pool.Raw().QueryRow(ctx, `SELECT to_jsonb(s)::text FROM `+schema+`.sessions s WHERE tenant_id=$1 AND user_id=$2 AND session_id=$3`, string(s.TenantID), string(s.UserID), s.SessionID).Scan(&after); err != nil || before != after {
		t.Fatal("rollback retained mixed-batch mutation of original control", err)
	}
}
