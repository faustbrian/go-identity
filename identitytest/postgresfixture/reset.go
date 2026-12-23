package postgresfixture

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	postgres "github.com/faustbrian/go-postgres/v3"
	"github.com/faustbrian/go-postgres/v3/postgrestest"
)

var (
	// ErrNotFixture reports a database this package did not open, or one whose
	// fixture-owned marker no longer matches. Nothing is deleted.
	ErrNotFixture = errors.New("postgresfixture: database is not an owned fixture")
	// ErrNamespace reports a malformed or reserved namespace, or a schema the
	// fixture's Setup did not create. Nothing is deleted.
	ErrNamespace = errors.New("postgresfixture: namespace is not fixture-created")
	// ErrNotFound reports a fixture-created namespace with no rows.
	ErrNotFound = errors.New("postgresfixture: namespace has no rows")
	// ErrLimit reports more than MaxResetRows rows. Nothing is deleted.
	ErrLimit = errors.New("postgresfixture: namespace exceeds the reset row limit")
	// ErrReset reports a failed reset transaction; it rolled back.
	ErrReset = errors.New("postgresfixture: reset failed")
)

// MaxResetRows is the most rows one IdentitytestReset call removes.
const MaxResetRows = 100000

// resetLockTimeout bounds how long a reset waits for table locks.
const resetLockTimeout = "5s"

// markerPrefix starts the database comment Open sets before caller Setup.
const markerPrefix = "postgresfixture-owned:"

// fixtureOwnership is recorded only by Open: the random marker written to
// the database comment and the schemas that caller Setup created.
type fixtureOwnership struct {
	marker  string
	schemas []string
}

var owned sync.Map // *postgrestest.Database -> fixtureOwnership

func ownedCount() int {
	n := 0
	owned.Range(func(any, any) bool { n++; return true })
	return n
}

// IdentitytestResetRequest names one schema created by the fixture's Setup.
type IdentitytestResetRequest struct {
	Namespace string
}

// IdentitytestResetResult reports the removed row count, 1..MaxResetRows.
type IdentitytestResetResult struct {
	RemovedCount uint32
}

// IdentitytestReset removes every row from the tables of one schema in a
// database this package's Open created, in one transaction. It refuses:
// use outside a test binary; a database Open did not return, or whose
// fixture marker comment no longer matches; pg_catalog, information_schema,
// public, pg_toast and every other pg_ schema; and any schema that existed
// before Setup ran or was created after it. Tables are locked with
// SET LOCAL lock_timeout before counting; more than MaxResetRows rows returns
// ErrLimit and an empty namespace returns ErrNotFound, both with no deletion.
// Rows are removed with TRUNCATE ONLY ... RESTRICT, so a reference from
// another schema fails the reset rather than cascading outside the namespace,
// and inheritance children or partitions in other schemas keep their rows.
// Open always starts its own container through postgrestest, which accepts no
// external DSN, so a reset can only reach a database this package created.
func IdentitytestReset(owner testing.TB, ctx context.Context, database *postgrestest.Database, req IdentitytestResetRequest) (IdentitytestResetResult, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return IdentitytestResetResult{}, ErrOwner
	}
	owner.Helper()
	if ctx == nil {
		return IdentitytestResetResult{}, ErrContext
	}
	if database == nil {
		return IdentitytestResetResult{}, ErrNotFixture
	}
	value, ok := owned.Load(database)
	if !ok {
		return IdentitytestResetResult{}, ErrNotFixture
	}
	ownership := value.(fixtureOwnership)
	if !validNamespace(req.Namespace) || !slices.Contains(ownership.schemas, req.Namespace) {
		return IdentitytestResetResult{}, ErrNamespace
	}
	if err := ctx.Err(); err != nil {
		return IdentitytestResetResult{}, err
	}
	pool, err := connectOwned(ctx, database.DSN())
	if err != nil {
		return IdentitytestResetResult{}, ErrReset
	}
	defer shutdownOwned(ctx, pool)
	count, err := resetNamespace(ctx, pool.SQLDB(), ownership.marker, req.Namespace)
	if err != nil {
		return IdentitytestResetResult{}, err
	}
	return IdentitytestResetResult{RemovedCount: count}, nil
}

func resetNamespace(ctx context.Context, db *sql.DB, marker, namespace string) (count uint32, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return 0, ErrReset
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.ExecContext(ctx, "SET LOCAL lock_timeout = '"+resetLockTimeout+"'"); err != nil {
		return 0, ErrReset
	}
	var comment sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT shobj_description(oid, 'pg_database') FROM pg_database WHERE datname = current_database()`).Scan(&comment); err != nil {
		return 0, ErrReset
	}
	if !comment.Valid || comment.String != markerPrefix+marker {
		return 0, ErrNotFixture
	}
	// Every ordinary table in the namespace, partitions included. Partitioned
	// parents hold no rows of their own and are skipped. Each statement below
	// uses ONLY, so inheritance children and partitions in other schemas are
	// neither locked, counted nor truncated.
	rows, err := tx.QueryContext(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = $1 AND c.relkind = 'r' ORDER BY c.relname`, namespace)
	if err != nil {
		return 0, ErrReset
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			_ = rows.Close()
			return 0, ErrReset
		}
		tables = append(tables, "ONLY "+quoteIdent(namespace)+"."+quoteIdent(name))
	}
	if rows.Close() != nil || rows.Err() != nil {
		return 0, ErrReset
	}
	if len(tables) == 0 {
		return 0, ErrNotFound
	}
	list := strings.Join(tables, ", ")
	if _, err := tx.ExecContext(ctx, "LOCK TABLE "+list+" IN ACCESS EXCLUSIVE MODE"); err != nil {
		return 0, ErrReset
	}
	var total int64
	for _, table := range tables {
		var n int64
		if err := tx.QueryRowContext(ctx, fmt.Sprintf("SELECT count(*) FROM (SELECT 1 FROM %s LIMIT %d) bounded", table, MaxResetRows+1)).Scan(&n); err != nil {
			return 0, ErrReset
		}
		total += n
		if total > MaxResetRows {
			return 0, ErrLimit
		}
	}
	if total == 0 {
		return 0, ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, "TRUNCATE TABLE "+list+" RESTRICT"); err != nil {
		return 0, ErrReset
	}
	if err := tx.Commit(); err != nil {
		return 0, ErrReset
	}
	committed = true
	return uint32(total), nil
}

// validNamespace accepts lowercase unquoted identifiers of 1..63 bytes and
// refuses every reserved or system schema.
// createdSchemas returns the schemas present after Setup but not before it.
func createdSchemas(before, after []string) []string {
	var created []string
	for _, s := range after {
		if !slices.Contains(before, s) {
			created = append(created, s)
		}
	}
	return created
}

func validNamespace(s string) bool {
	if len(s) == 0 || len(s) > 63 || s == "public" || s == "information_schema" || strings.HasPrefix(s, "pg_") {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c >= 'a' && c <= 'z' || c == '_' || i > 0 && c >= '0' && c <= '9' {
			continue
		}
		return false
	}
	return true
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func connectOwned(ctx context.Context, dsn string) (*postgres.Pool, error) {
	return postgres.Connect(ctx, postgres.Config{
		DSN: dsn, ResolveDSN: postgres.ResolveNativeDSN,
		StartupPolicy: postgres.StartupPing, MaxConns: 1,
		ConnectTimeout: 5 * time.Second, PingTimeout: 5 * time.Second,
	})
}

func shutdownOwned(parent context.Context, pool *postgres.Pool) {
	//glippy:ignore context/no-background -- pool shutdown must finish even when the reset context was canceled.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 5*time.Second)
	defer cancel()
	_ = pool.Shutdown(ctx)
}

// ownSetup wraps caller Setup: before it, record existing schemas and set a
// random marker comment on the fixture database; after it, record the
// schemas Setup created. Only those may be reset. Recording never changes
// Open's outcome: caller Setup always runs exactly once, and a recording
// failure only leaves the database without reset ownership.
func ownSetup(setup func(context.Context, string) error, record *fixtureOwnership) func(context.Context, string) error {
	return func(ctx context.Context, dsn string) error {
		before, marker, ok := markFixture(ctx, dsn)
		if err := setup(ctx, dsn); err != nil {
			return err
		}
		if !ok {
			return nil
		}
		pool, err := connectOwned(ctx, dsn)
		if err != nil {
			return nil
		}
		defer shutdownOwned(ctx, pool)
		after, err := schemaNames(ctx, pool.SQLDB())
		if err != nil {
			return nil
		}
		record.schemas = createdSchemas(before, after)
		record.marker = marker
		return nil
	}
}

func markFixture(ctx context.Context, dsn string) (before []string, marker string, ok bool) {
	var token [16]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, "", false
	}
	pool, err := connectOwned(ctx, dsn)
	if err != nil {
		return nil, "", false
	}
	defer shutdownOwned(ctx, pool)
	before, err = schemaNames(ctx, pool.SQLDB())
	if err != nil {
		return nil, "", false
	}
	marker = hex.EncodeToString(token[:])
	// COMMENT takes no bind parameters; PostgreSQL quotes both values itself.
	var statement string
	if err := pool.SQLDB().QueryRowContext(ctx, `SELECT format('COMMENT ON DATABASE %I IS %L', current_database(), $1::text)`, markerPrefix+marker).Scan(&statement); err != nil {
		return nil, "", false
	}
	if _, err := pool.SQLDB().ExecContext(ctx, statement); err != nil {
		return nil, "", false
	}
	return before, marker, true
}

func schemaNames(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx, `SELECT nspname FROM pg_namespace ORDER BY nspname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		names = append(names, s)
	}
	return names, rows.Err()
}
