package identity

import (
	"context"
	"time"
)

// CallerCause reports why the caller's context ended: ctx.Err when it is set,
// otherwise context.DeadlineExceeded when ctx has a deadline the wall clock
// has reached, otherwise nil. A database driver can cancel a statement at the
// deadline before the context's timer has fired and set ctx.Err; that is
// still the caller's deadline, not an outage, and must be reported as one.
func CallerCause(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}
