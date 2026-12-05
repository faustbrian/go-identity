package postgres

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func TestAnonymizedSessionCacheTargetPagesExactOriginalIDs(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ids   []string
		after string
		limit int
		want  []string
		next  string
	}{
		{name: "empty", limit: 1},
		{name: "last page", ids: []string{"session-b"}, after: "session-a", limit: 2, want: []string{"session-b"}},
		{name: "exact boundary", ids: []string{"session-a", "session-b"}, limit: 2, want: []string{"session-a", "session-b"}},
		{name: "lookahead", ids: []string{"session-a", "session-b", "session-c"}, limit: 2, want: []string{"session-a", "session-b"}, next: "session-b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := newCacheTargetTestReader(tc.ids...)
			got, err := readSessionCacheTargetPage(t.Context(), reader, "session_store", cacheTargetTestScope(), tc.after, tc.limit)
			if err != nil || !reflect.DeepEqual(got.SessionIDs, tc.want) || got.NextAfter != tc.next || got.HasMore != (tc.next != "") {
				t.Fatal("target page lost its exact ordered IDs or continuation", err)
			}
			if !reader.rows.closed || reader.rows.scanned != len(tc.ids) {
				t.Fatal("target read leaked rows or failed to validate its lookahead")
			}
			if !reflect.DeepEqual(reader.args, []any{"cache-tenant", "cache-subject", tc.after, int32(tc.limit + 1)}) {
				t.Fatal("target query did not bind the exact subject and one-row lookahead")
			}
			query := strings.Join(strings.Fields(reader.query), " ")
			if query != `SELECT session_id FROM "session_store"."session_issuances" WHERE tenant_id=$1 AND user_id BETWEEN $2 AND $2 AND session_id>$3 ORDER BY user_id,session_id LIMIT $4::integer` {
				t.Fatal("target projection expanded beyond exact subject retained original IDs")
			}
		})
	}
}

func TestAnonymizedSessionCacheTargetMaximumPageAndIDBoundary(t *testing.T) {
	ids := make([]string, 33)
	for i := range ids {
		ids[i] = fmt.Sprintf("session-%02d", i)
	}
	reader := newCacheTargetTestReader(ids...)
	got, err := readSessionCacheTargetPage(t.Context(), reader, "session_store", cacheTargetTestScope(), "", 32)
	if err != nil || len(got.SessionIDs) != 32 || !reflect.DeepEqual(got.SessionIDs, ids[:32]) || !got.HasMore || got.NextAfter != ids[31] || reader.rows.scanned != 33 {
		t.Fatal("maximum target page did not return 32 owned IDs and exactly one validated lookahead", err)
	}
	if reader.args[3] != int32(33) {
		t.Fatal("maximum target query lost its bounded native integer binding")
	}
	longID := strings.Repeat("s", 128)
	reader = newCacheTargetTestReader(longID)
	got, err = readSessionCacheTargetPage(t.Context(), reader, "session_store", cacheTargetTestScope(), "", 1)
	if err != nil || !reflect.DeepEqual(got.SessionIDs, []string{longID}) || got.HasMore || got.NextAfter != "" {
		t.Fatal("valid native session ID boundary rejected", err)
	}
}

func TestAnonymizedSessionCacheTargetAcceptsCanonicalDirectoryScopeWithoutNativeSessions(t *testing.T) {
	scope := cacheTargetTestScope()
	scope.TenantID, scope.UserID = "cache-tenant-ä", "cache-subject-ö"
	reader := newCacheTargetTestReader()
	got, err := readSessionCacheTargetPage(t.Context(), reader, "session_store", scope, "", 1)
	if err != nil || !reflect.DeepEqual(got, SessionCacheTargetPage{}) {
		t.Fatal("valid directory scope without native sessions must return an ordinary empty page", err)
	}
	if !reflect.DeepEqual(reader.args, []any{string(scope.TenantID), string(scope.UserID), "", int32(2)}) || !reader.rows.closed {
		t.Fatal("directory scope was changed or rejected instead of reaching exact native-history lookup")
	}
}

func TestAnonymizedSessionCacheTargetRejectsCorruptOrUnboundedPages(t *testing.T) {
	for name, ids := range map[string][]string{
		"invalid first":       {"bad id"},
		"invalid lookahead":   {"session-b", "bad id"},
		"duplicate":           {"session-b", "session-b"},
		"descending":          {"session-c", "session-b"},
		"cursor repeated":     {"session-a"},
		"before cursor":       {"session-0"},
		"more than lookahead": {"session-b", "session-c", "session-d"},
		"oversized":           {strings.Repeat("a", 129)},
		"empty ID":            {""},
	} {
		t.Run(name, func(t *testing.T) {
			reader := newCacheTargetTestReader(ids...)
			got, err := readSessionCacheTargetPage(t.Context(), reader, "session_store", cacheTargetTestScope(), "session-a", 1)
			if _, ok := errors.AsType[identity.UnavailableError](err); !ok || !reflect.DeepEqual(got, SessionCacheTargetPage{}) || !reader.rows.closed {
				t.Fatal("corrupt retained IDs became a plausible complete or partial page", err)
			}
		})
	}
}

func TestAnonymizedSessionCacheTargetFailsClosedOnMissingOrFailedHistory(t *testing.T) {
	for name, change := range map[string]func(*cacheTargetTestReader){
		"index absent or invalid": func(r *cacheTargetTestReader) { r.ready = false },
		"catalog error":           func(r *cacheTargetTestReader) { r.readyErr = errors.New("private history diagnostic") },
		"catalog no row":          func(r *cacheTargetTestReader) { r.readyErr = pgx.ErrNoRows },
		"query error":             func(r *cacheTargetTestReader) { r.queryErr = errors.New("private history diagnostic") },
		"query no rows error":     func(r *cacheTargetTestReader) { r.queryErr = pgx.ErrNoRows },
		"scan error":              func(r *cacheTargetTestReader) { r.rows.scanErr = errors.New("private history diagnostic") },
		"iteration error":         func(r *cacheTargetTestReader) { r.rows.err = errors.New("private history diagnostic") },
	} {
		t.Run(name, func(t *testing.T) {
			reader := newCacheTargetTestReader("session-a")
			change(reader)
			got, err := readSessionCacheTargetPage(t.Context(), reader, "session_store", cacheTargetTestScope(), "", 1)
			if _, ok := errors.AsType[identity.UnavailableError](err); !ok || !reflect.DeepEqual(got, SessionCacheTargetPage{}) {
				t.Fatal("unavailable retained history became an empty or partial page", err)
			}
			if strings.Contains(err.Error(), "private") {
				t.Fatal("storage failure disclosed private diagnostics")
			}
			if (!reader.ready || reader.readyErr != nil) && reader.query != "" {
				t.Fatal("retained IDs were read without a physically usable ordered index")
			}
			if reader.query != "" && reader.queryErr == nil && !reader.rows.closed {
				t.Fatal("failed target observation leaked its rows")
			}
		})
	}
}

func TestAnonymizedSessionCacheTargetValidatesScopeAndBoundsBeforeIO(t *testing.T) {
	validScope := cacheTargetTestScope()
	for name, change := range map[string]func(*kernel.UserAnonymizeCascadeScope, *string, *int){
		"empty tenant":     func(s *kernel.UserAnonymizeCascadeScope, _ *string, _ *int) { s.TenantID = "" },
		"invalid user":     func(s *kernel.UserAnonymizeCascadeScope, _ *string, _ *int) { s.UserID = "bad user" },
		"invalid cascade":  func(s *kernel.UserAnonymizeCascadeScope, _ *string, _ *int) { s.CascadeID = "bad" },
		"zero generation":  func(s *kernel.UserAnonymizeCascadeScope, _ *string, _ *int) { s.Generation = 0 },
		"invalid cursor":   func(_ *kernel.UserAnonymizeCascadeScope, a *string, _ *int) { *a = "bad cursor" },
		"oversized cursor": func(_ *kernel.UserAnonymizeCascadeScope, a *string, _ *int) { *a = strings.Repeat("c", 129) },
		"zero limit":       func(_ *kernel.UserAnonymizeCascadeScope, _ *string, l *int) { *l = 0 },
		"negative limit":   func(_ *kernel.UserAnonymizeCascadeScope, _ *string, l *int) { *l = -1 },
		"oversized limit":  func(_ *kernel.UserAnonymizeCascadeScope, _ *string, l *int) { *l = 33 },
	} {
		t.Run(name, func(t *testing.T) {
			scope, after, limit := validScope, "", 1
			change(&scope, &after, &limit)
			reader := newCacheTargetTestReader()
			got, err := readSessionCacheTargetPage(t.Context(), reader, "session_store", scope, after, limit)
			if _, ok := errors.AsType[identity.InvalidInputError](err); !ok || !reflect.DeepEqual(got, SessionCacheTargetPage{}) || reader.calls != 0 {
				t.Fatal("invalid target scope or page bound reached storage", err)
			}
		})
	}
	for _, schema := range []string{"", "public", "identity", "bad.schema"} {
		reader := newCacheTargetTestReader()
		if _, err := readSessionCacheTargetPage(t.Context(), reader, schema, validScope, "", 1); err == nil || reader.calls != 0 {
			t.Fatal("invalid dedicated schema reached storage", err)
		}
	}
	reader := newCacheTargetTestReader()
	if _, err := readSessionCacheTargetPage(nil, reader, "session_store", validScope, "", 1); err == nil || reader.calls != 0 {
		t.Fatal("nil context reached storage", err)
	}
	if _, err := readSessionCacheTargetPage(t.Context(), nil, "session_store", validScope, "", 1); err == nil {
		t.Fatal("nil reader admitted")
	}
	if _, err := NewAnonymizedSessionCacheTargetReader(nil, Config{Schema: "session_store", MaximumDuration: time.Second}, kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}, 1); err == nil {
		t.Fatal("nil primary admitted")
	}
	var zero *AnonymizedSessionCacheTargetReader
	if _, err := zero.ReadPage(t.Context(), validScope, "", 1); err == nil {
		t.Fatal("zero public reader admitted")
	}
	if err := zero.CheckReady(t.Context()); err == nil {
		t.Fatal("zero readiness reader admitted")
	}
}

func TestAnonymizedSessionCacheTargetCancellationNeverReturnsAPage(t *testing.T) {
	for _, when := range []string{"before", "catalog", "scan", "end"} {
		t.Run(when, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reader := newCacheTargetTestReader("session-a")
			switch when {
			case "before":
				cancel()
			case "catalog":
				reader.afterReady = cancel
			case "scan":
				reader.rows.afterScan = cancel
			case "end":
				reader.rows.afterEnd = cancel
			}
			got, err := readSessionCacheTargetPage(ctx, reader, "session_store", cacheTargetTestScope(), "", 1)
			if _, ok := errors.AsType[identity.CancelledError](err); !ok || !reflect.DeepEqual(got, SessionCacheTargetPage{}) {
				t.Fatal("cancellation returned a plausible target page", err)
			}
		})
	}
}

func TestAnonymizedSessionCacheTargetDeadlineNeverReturnsAPage(t *testing.T) {
	ctx, cancel := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancel()
	reader := newCacheTargetTestReader("session-a")
	got, err := readSessionCacheTargetPage(ctx, reader, "session_store", cacheTargetTestScope(), "", 1)
	if _, ok := errors.AsType[identity.DeadlineExceededError](err); !ok || !reflect.DeepEqual(got, SessionCacheTargetPage{}) || reader.calls != 0 {
		t.Fatal("expired read returned targets or reached storage", err)
	}
}

func TestAnonymizedSessionCacheTargetPageIsOwnedAndRedacted(t *testing.T) {
	reader := newCacheTargetTestReader("private-session-a", "private-session-b")
	got, err := readSessionCacheTargetPage(t.Context(), reader, "session_store", cacheTargetTestScope(), "", 1)
	if err != nil {
		t.Fatal(err)
	}
	reader.rows.ids[0] = "changed"
	if got.SessionIDs[0] != "private-session-a" || got.NextAfter != "private-session-a" {
		t.Fatal("returned page aliases driver-owned storage")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s"} {
		if strings.Contains(fmt.Sprintf(format, got), "private-session") {
			t.Fatal("default page diagnostics disclose session IDs")
		}
	}
}

func cacheTargetTestScope() kernel.UserAnonymizeCascadeScope {
	return kernel.UserAnonymizeCascadeScope{TenantID: "cache-tenant", UserID: "cache-subject", CascadeID: "AgICAgICAgICAgICAgICAg", Generation: 1}
}

type cacheTargetTestReader struct {
	ready              bool
	readyErr, queryErr error
	afterReady         func()
	rows               *cacheTargetTestRows
	query              string
	args               []any
	calls              int
}

func newCacheTargetTestReader(ids ...string) *cacheTargetTestReader {
	return &cacheTargetTestReader{ready: true, rows: &cacheTargetTestRows{ids: ids}}
}

func (r *cacheTargetTestReader) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row {
	r.calls++
	return cacheTargetTestRow{reader: r}
}

func (r *cacheTargetTestReader) Query(_ context.Context, query string, args ...any) (pgx.Rows, error) {
	r.calls++
	r.query, r.args = query, append([]any(nil), args...)
	return r.rows, r.queryErr
}

type cacheTargetTestRow struct{ reader *cacheTargetTestReader }

func (r cacheTargetTestRow) Scan(dest ...any) error {
	if r.reader.afterReady != nil {
		r.reader.afterReady()
	}
	if r.reader.readyErr != nil {
		return r.reader.readyErr
	}
	if len(dest) != 1 {
		return errors.New("readiness must project one boolean")
	}
	*(dest[0].(*bool)) = r.reader.ready
	return nil
}

type cacheTargetTestRows struct {
	pgx.Rows
	ids                 []string
	scanned, next       int
	closed              bool
	err, scanErr        error
	afterScan, afterEnd func()
}

func (r *cacheTargetTestRows) Close() { r.closed = true }
func (r *cacheTargetTestRows) Next() bool {
	if r.next == len(r.ids) {
		if r.afterEnd != nil {
			r.afterEnd()
		}
		return false
	}
	r.next++
	return true
}
func (r *cacheTargetTestRows) Scan(dest ...any) error {
	if r.afterScan != nil {
		r.afterScan()
	}
	if r.scanErr != nil {
		return r.scanErr
	}
	if len(dest) != 1 {
		return errors.New("target page must project session ID only")
	}
	*(dest[0].(*string)) = r.ids[r.next-1]
	r.scanned++
	return nil
}
func (r *cacheTargetTestRows) Err() error { return r.err }
