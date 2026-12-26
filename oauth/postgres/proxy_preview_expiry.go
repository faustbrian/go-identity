package postgres

import (
	"context"
	"net/url"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

type proxyPreviewExpiryPosition struct {
	expires time.Time
	tenant  string
	flow    string
}

type proxyPreviewExpiredBinding struct {
	position proxyPreviewExpiryPosition
	callback []byte
}

// EraseExpiredBindings ends abandoned preview bindings whose expiry has
// passed: it erases the sealed callback proof and records the terminal
// expired version 4 with expired_at. It requires
// ProxyPreviewExpiryMigrationSource. It is a trusted backend maintenance
// operation, not an HTTP endpoint, and never opens the proof or the binding,
// settles a binding, changes a session or journal, or touches a settled,
// retired or unexpired binding. A binding that cannot be opened is erased
// like any other, so it never stalls later passes.
//
// A binding whose callback command has a claim without a terminal journal is
// skipped: its outcome is not yet known. One whose callback journal is
// terminal, such as a refused handoff, or that has no claim, is erased.
//
// maximum bounds examined rows to 1..100. Pass an empty cursor initially,
// then the returned cursor until it is empty. Cursors hold only expiry and
// row identifiers and grant no authority. Skipped rows advance pagination, so
// run another sweep from the beginning to revisit them and rows skipped while
// locked. A batch commits atomically. On error the count and cursor are
// withheld; a failed commit acknowledgement has an unknown outcome and may be
// retried safely. The caller owns scheduling; the service starts no goroutine.
func (s *ProxyPreviewService) EraseExpiredBindings(ctx context.Context, maximum int, cursor string) (erased int, next string, err error) {
	if s == nil || s.signin == nil || s.signin.start == nil || ctx == nil || maximum < 1 || maximum > 100 {
		return 0, "", identity.InvalidInputError{Field: "oauth_proxy_preview_expiry"}
	}
	after, err := parseProxyPreviewExpiryCursor(cursor)
	if err != nil {
		return 0, "", err
	}
	start := s.signin.start
	ctx, stop := context.WithTimeout(ctx, start.config.MaximumDuration)
	defer stop()
	failure := func() (int, string, error) {
		if cause := identity.CallerCause(ctx); cause != nil {
			return 0, "", cause
		}
		return 0, "", identity.UnavailableError{}
	}
	tx, err := start.pool.Raw().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return failure()
	}
	defer func() {
		//glippy:ignore context/no-background -- the rollback must outlive the caller's cancelled context; it is bounded by the service duration.
		cleanup, cancel := context.WithTimeout(context.Background(), start.config.MaximumDuration)
		defer cancel()
		_ = tx.Rollback(cleanup)
		if recover() != nil {
			erased, next, err = 0, "", identity.UnavailableError{}
		}
	}()
	table := rpQuotedSchema(start.config.Schema) + ".proxy_preview_bindings"
	rows, err := tx.Query(ctx, `SELECT expires_at,tenant_id,flow_id,callback_command_id
 FROM `+table+`
 WHERE version=1 AND expires_at<=clock_timestamp() AND (expires_at,tenant_id,flow_id)>($1,$2,$3)
 ORDER BY expires_at,tenant_id,flow_id LIMIT $4 FOR UPDATE SKIP LOCKED`, after.expires, after.tenant, after.flow, maximum)
	if err != nil {
		return failure()
	}
	defer rows.Close()
	candidates := make([]proxyPreviewExpiredBinding, 0, maximum)
	for rows.Next() {
		var c proxyPreviewExpiredBinding
		if rows.Scan(&c.position.expires, &c.position.tenant, &c.position.flow, &c.callback) != nil || len(candidates) >= maximum {
			return failure()
		}
		candidates = append(candidates, c)
	}
	if rows.Err() != nil {
		return failure()
	}
	rows.Close()
	for _, c := range candidates {
		// Erasure only removes the sealed proof of a binding whose own row is
		// open and expired, so it needs no authentication of the binding: a
		// corrupt binding, or one sealed under a key no longer retained, could
		// never complete anyway and must not stall every later pass.
		var pending bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM identity.identity_command_id_claims m WHERE m.command_id=$1
 AND NOT EXISTS(SELECT 1 FROM identity.commands d WHERE d.command_id=m.command_id AND d.state IN ('committed','aborted')))`, c.callback).Scan(&pending); err != nil {
			return failure()
		}
		if pending {
			continue
		}
		tag, err := tx.Exec(ctx, `UPDATE `+table+` SET version=4,proof_ciphertext=NULL,expired_at=clock_timestamp()
 WHERE tenant_id=$1 AND flow_id=$2 AND callback_command_id=$3 AND version=1 AND expires_at<=clock_timestamp()`, c.position.tenant, c.position.flow, c.callback)
		if err != nil || tag.RowsAffected() != 1 {
			return failure()
		}
		erased++
	}
	if len(candidates) == maximum {
		next = candidates[len(candidates)-1].position.cursor()
	}
	if err := tx.Commit(ctx); err != nil {
		return failure()
	}
	return erased, next, nil
}

func (p proxyPreviewExpiryPosition) cursor() string {
	return (url.Values{"expires": {p.expires.UTC().Format(time.RFC3339Nano)}, "flow": {p.flow}, "tenant": {p.tenant}}).Encode()
}

func parseProxyPreviewExpiryCursor(cursor string) (proxyPreviewExpiryPosition, error) {
	invalid := identity.InvalidInputError{Field: "oauth_proxy_preview_expiry_cursor"}
	if cursor == "" {
		return proxyPreviewExpiryPosition{expires: time.Unix(0, 0).UTC()}, nil
	}
	if len(cursor) > 1024 || strings.Count(cursor, "&") != 2 {
		return proxyPreviewExpiryPosition{}, invalid
	}
	fields, err := url.ParseQuery(cursor)
	if err != nil || len(fields) != 3 || len(fields["expires"]) != 1 || len(fields["tenant"]) != 1 || len(fields["flow"]) != 1 || fields.Encode() != cursor {
		return proxyPreviewExpiryPosition{}, invalid
	}
	expires, err := time.Parse(time.RFC3339Nano, fields.Get("expires"))
	if err != nil || !rpUTCTime(expires) {
		return proxyPreviewExpiryPosition{}, invalid
	}
	tenant, flow := fields.Get("tenant"), fields.Get("flow")
	if !rpDirectoryID(tenant) {
		return proxyPreviewExpiryPosition{}, invalid
	}
	if _, err := identity.ParsePreAuthTransactionID(flow); err != nil {
		return proxyPreviewExpiryPosition{}, invalid
	}
	position := proxyPreviewExpiryPosition{expires: expires, tenant: tenant, flow: flow}
	if position.cursor() != cursor {
		return proxyPreviewExpiryPosition{}, invalid
	}
	return position, nil
}
