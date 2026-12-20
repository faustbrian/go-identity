package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
)

type deletionConfirmationDiscardProbe struct {
	DeletionPreparedConfirmation
	t               *testing.T
	timeout         time.Duration
	called, expired bool
}

func (p *deletionConfirmationDiscardProbe) TransferForDelivery(ctx context.Context, slot uint16, discard func(context.Context, []byte) error) error {
	p.t.Helper()
	p.called = true
	deadline, bounded := ctx.Deadline()
	if !bounded {
		p.t.Error("confirmation disposal has no cleanup deadline")
		return nil
	}
	remaining := time.Until(deadline)
	if remaining > p.timeout || slot != 0 {
		p.t.Error("confirmation disposal lost its independent configured bound")
		return nil
	}
	if err := discard(ctx, []byte("synthetic-discard-only-confirmation")); err != nil {
		p.t.Error("discard callback rejected original confirmation")
	}
	<-ctx.Done()
	p.expired = errors.Is(ctx.Err(), context.DeadlineExceeded)
	return ctx.Err()
}

func TestDeletionConfirmationDiscardUsesAnIndependentDeadline(t *testing.T) {
	probe := &deletionConfirmationDiscardProbe{t: t, timeout: 10 * time.Millisecond}
	discardDeletionConfirmation(probe, probe.timeout)
	if !probe.called {
		t.Fatal("original prepared confirmation was not discarded")
	}
	if !probe.expired {
		t.Fatal("confirmation disposal outlived its configured deadline")
	}
}
