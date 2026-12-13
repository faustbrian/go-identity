package apikey

import (
	"context"
	"fmt"
	"io"

	identity "github.com/faustbrian/go-identity"
)

// DeleteExpiredRequest selects one keyed administrator cleanup page. The native
// owner authenticates the real human and requires explicit tenant-wide cleanup
// authorization; neither a key's owner nor a caller-supplied actor grants it.
// Cursor is opaque and at most 512 bytes. Limit is mandatory, from 1 to 500,
// and bounds processed key records, not only changed records. One further row
// may be read to detect continuation. Each continuation retains the original
// primary-clock expiry cutoff; a new sweep starts empty. This is a live keyset
// sweep, not a held snapshot: concurrent inserts behind its position wait for
// a later sweep and every page independently requires current administrator
// authorization.
type DeleteExpiredRequest struct {
	Authentication Authentication
	IdempotencyKey identity.IdempotencyKey
	Cursor         string
	Limit          uint16
	CorrelationID  string
}

// Validate checks shape before cursor decoding or state access. Authentication,
// administrator policy and current authority remain native execution checks.
func (r DeleteExpiredRequest) Validate() error {
	if r.Authentication.Validate() != nil || r.IdempotencyKey == (identity.IdempotencyKey{}) || len(r.Cursor) > 512 || r.Limit < 1 || r.Limit > 500 || len(r.CorrelationID) > 128 {
		return ErrInvalid
	}
	return nil
}

// DeleteExpiredResult reports an original committed page, never a current key
// principal. Deleted counts new deny-all tombstones; existing tombstones retain
// their lineage and are not changed again. Zero is valid, including a page of
// unexpired or no-expiry keys. NextCursor is absent only at the end of the scan.
// On an uncertain outcome no count/cursor is disclosed; retry the exact keyed
// request rather than guessing another command. Receipt retains native outcome
// and original command identity for reconciliation.
type DeleteExpiredResult struct {
	Receipt    identity.CommandResult
	Deleted    uint32
	NextCursor string
}

// ExpiredDeleter is the additive administrator extension. Existing Service
// implementations stay source-compatible. Implementations must bound contexts,
// commit a page atomically with its protected batch audit and lifecycle, retain
// the exact original count/cursor for keyed replay and never delete key rows,
// reconstruct secrets, repeat a mutation or silently retry an unknown commit.
type ExpiredDeleter interface {
	DeleteExpired(context.Context, DeleteExpiredRequest) (DeleteExpiredResult, error)
}

func (DeleteExpiredRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "apikey.DeleteExpiredRequest(redacted)")
}
func (DeleteExpiredRequest) MarshalJSON() ([]byte, error) { return nil, ErrDisclosure }
