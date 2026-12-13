//go:build integration

package postgres_test

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"
)

type expiryQueryTrace struct {
	mu        sync.Mutex
	sql       string
	args      []any
	oids      []uint32
	formats   []int16
	positions []string
	limits    []int64
	count     int
	total     int
	failed    bool
}

// Match the existing source-authority observer: Work uses ExecParams, not
// pgx.QueryTracer. Inspect only sent expiry SELECT bindings (IDs and limit),
// never inbound rows or unrelated bindings that may contain credentials.
type expiryProtocolWriter struct {
	destination io.Writer
	trace       *expiryQueryTrace
	selected    *pgproto3.Parse
}

func (w *expiryProtocolWriter) Write(data []byte) (int, error) {
	n, err := w.destination.Write(data)
	if err != nil || n != len(data) {
		return n, err
	}
	w.trace.mu.Lock()
	defer w.trace.mu.Unlock()
	for len(data) > 0 {
		if data[0] == 0 { // Untyped startup contains no selected SQL.
			break
		}
		if len(data) < 5 {
			w.trace.failed = true
			break
		}
		length := uint64(binary.BigEndian.Uint32(data[1:5]))
		if length < 4 || length+1 > uint64(len(data)) {
			w.trace.failed = true
			break
		}
		end := int(length) + 1
		body := data[5:end]
		switch data[0] {
		case 'P':
			w.selected = nil
			var parsed pgproto3.Parse
			if parsed.Decode(body) != nil {
				w.trace.failed = true
				break
			}
			if strings.HasPrefix(parsed.Query, "SELECT key_id,convert_from(record,'UTF8') FROM identity_api_keys.keys ") {
				w.selected = &parsed
			}
		case 'B':
			w.trace.total++
			if w.selected == nil {
				break
			}
			var bound pgproto3.Bind
			if bound.Decode(body) != nil || bound.PreparedStatement != w.selected.Name || len(bound.Parameters) != 4 || len(bound.ParameterFormatCodes) != 4 || !slices.Equal(w.selected.ParameterOIDs, []uint32{pgtype.TextOID, pgtype.TextOID, pgtype.TextOID, pgtype.Int8OID}) {
				w.trace.failed = true
				break
			}
			if !slices.Equal(bound.ParameterFormatCodes, []int16{pgtype.BinaryFormatCode, pgtype.BinaryFormatCode, pgtype.BinaryFormatCode, pgtype.BinaryFormatCode}) || len(bound.Parameters[0]) > 128 || len(bound.Parameters[1]) > 128 || len(bound.Parameters[2]) > 128 || len(bound.Parameters[3]) != 8 {
				w.trace.failed = true
				break
			}
			var limit int64
			if _, err := binary.Decode(bound.Parameters[3], binary.BigEndian, &limit); err != nil || limit < 1 || limit > 501 {
				w.trace.failed = true
				break
			}
			w.trace.sql = w.selected.Query
			w.trace.args = []any{string(bound.Parameters[0]), string(bound.Parameters[1]), string(bound.Parameters[2]), limit}
			w.trace.oids, w.trace.formats = slices.Clone(w.selected.ParameterOIDs), slices.Clone(bound.ParameterFormatCodes)
			w.trace.positions = append(w.trace.positions, string(bound.Parameters[2]))
			w.trace.limits = append(w.trace.limits, limit)
			w.trace.count++
			w.selected = nil
		case 'Q':
			w.trace.total++
		}
		data = data[end:]
	}
	return n, err
}

// The existing native fixture owns the engine/schema/bootstrap. Synthetic rows
// below supply scale only; genuine administrator/owner behavior is proved by
// TestDeleteExpiredGenuineAdministratorPagesAndExactReplay, not these clones.
func TestDeleteExpiredIndexedPlansAndBoundedNativeBatch(t *testing.T) {
	f := setupNativeConsumer(t)
	service, c := expiryLegacyService(t, f)
	template := expiryImport(t, f, service, c, f.caller, f.user, "expiry-planner-template", time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond), false)
	if _, err := f.pool.Raw().Exec(f.ctx, `INSERT INTO identity_api_keys.keys(tenant_id,configuration_id,key_id,user_id,pepper_version,lookup_digest,record)
 SELECT tenant_id,configuration_id,'plan-'||lpad(n::text,22,'0'),user_id,pepper_version,
 decode(md5(n::text)||md5(n::text),'hex'),
 convert_to(replace(convert_from(record,'UTF8'),$3,'plan-'||lpad(n::text,22,'0')),'UTF8')
 FROM identity_api_keys.keys CROSS JOIN generate_series(1,20000) n
 WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, "legacy", string(template.ID)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `ANALYZE identity_api_keys.keys`); err != nil {
		t.Fatal(err)
	}
	trace := &expiryQueryTrace{}
	original := f.pool.Raw().Config().ConnConfig
	pool, err := database.Connect(f.ctx, database.Config{DSN: original.ConnString(), MaxConns: 4, Configure: func(config *database.PoolConfig) error {
		config.ConnConfig.Database = original.Database
		config.ConnConfig.RuntimeParams = maps.Clone(original.RuntimeParams)
		config.ConnConfig.BuildFrontend = func(reader io.Reader, writer io.Writer) *pgproto3.Frontend {
			return pgproto3.NewFrontend(reader, &expiryProtocolWriter{destination: writer, trace: trace})
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	traced, err := apikeypg.NewService(pool, c)
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	out, err := traced.DeleteExpired(f.ctx, apikey.DeleteExpiredRequest{Authentication: f.caller, IdempotencyKey: expiryKey(t, "expiry-representative-batch"), Limit: 500})
	if err != nil || out.Deleted != 500 || out.NextCursor == "" {
		t.Fatal("actual bounded dense-expired native batch failed", err)
	}
	elapsed := time.Since(started)
	trace.mu.Lock()
	sql, arguments, scans, total := trace.sql, append([]any(nil), trace.args...), trace.count, trace.total
	oids, formats := slices.Clone(trace.oids), slices.Clone(trace.formats)
	positions, limits, failed := slices.Clone(trace.positions), slices.Clone(trace.limits), trace.failed
	trace.mu.Unlock()
	if failed || scans != 35 || len(arguments) != 4 || len(limits) != scans || len(positions) != scans {
		t.Fatal("native batch amplified, omitted or lost its bounded subreads")
	}
	for i, limit := range limits {
		want := int64(15)
		if i == scans-1 {
			want = 6
		}
		if limit != want || i >= 2 && positions[i] <= positions[i-1] {
			t.Fatal("native subreads exceeded their wire budget or repeated a position")
		}
	}
	for i, argument := range arguments {
		want := "string"
		if i == 3 {
			want = "int64"
		}
		if fmt.Sprintf("%T", argument) != want {
			t.Fatal("actual driver binding type changed", i)
		}
	}
	t.Logf("actual native batch: 20001 legacy rows, 500 tombstones, %d bounded subreads, %d total protocol statements, end-to-end=%s; captured wire OIDs=%v formats=%v; SQL=%s", scans, total, elapsed, oids, formats, sql)
	tx, err := pool.Raw().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	var server, primaryIndex string
	if err := tx.QueryRow(f.ctx, `SELECT current_setting('server_version'),pg_get_indexdef(indexrelid) FROM pg_index WHERE indrelid='identity_api_keys.keys'::regclass AND indisprimary`).Scan(&server, &primaryIndex); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; isolated 20001 legacy rows in the genuine tenant/profile; installed primary index=%s; no added index", server, primaryIndex)
	for _, variant := range []struct {
		name, after string
		limit       int64
	}{
		{"dense-first-max-subread", "", 15},
		{"one-record-page", "", 2},
		{"short-final-subread", "plan-0000000000000000019995", 6},
		{"sparse-tail", "plan-0000000000000000019995", 15},
		{"no-match", "zzzz", 15},
	} {
		for sample := 0; sample < 3; sample++ {
			values := [][]byte{[]byte(arguments[0].(string)), []byte(arguments[1].(string)), []byte(variant.after), make([]byte, 8)}
			if _, err := binary.Encode(values[3], binary.BigEndian, variant.limit); err != nil {
				t.Fatal(err)
			}
			began := time.Now()
			rows := pgx.RowsFromResultReader(pgtype.NewMap(), tx.Conn().PgConn().ExecParams(f.ctx, "EXPLAIN(ANALYZE,BUFFERS) "+sql, values, oids, formats, nil))
			var plan strings.Builder
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				plan.WriteString(line)
				plan.WriteByte('\n')
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s sample=%d client=%s:\n%s", variant.name, sample, time.Since(began), plan.String())
		}
	}
}
