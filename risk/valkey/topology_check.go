package valkey

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/faustbrian/go-identity/risk"
)

const (
	// topologyProbeTimeout bounds one probe below the owner's own timeout.
	topologyProbeTimeout = 2 * time.Second
	// topologyProbeInterval reuses the last result so frequent readiness polls
	// cost at most one probe connection per interval.
	topologyProbeInterval = 5 * time.Second
)

// topologyProbe single-flights CheckTopology and remembers its last result.
type topologyProbe struct {
	mu     sync.Mutex
	at     time.Time
	result error
}

// CheckTopology probes, once, whether the endpoint matches the configured
// topology profile (standalone, replicated-primary or cluster-single-shard),
// using the same read-only profile script every operation runs. A standalone
// profile pointed at a primary with replicas, a replica, or a primary without
// noeviction is refused here instead of retiring the owner on its first
// operation. A refusal and a transport failure both match ErrUnavailable.
//
// The probe uses its own short-lived connection, outside the operation pool,
// bounded by min(Timeout, 2s); it counts as active work, so Close cancels and
// joins it. It never retires the owner and creates no marker, TTL or evidence. Concurrent calls share one probe, and a result is
// reused for 5s, so readiness polling cannot storm the endpoint. Success is a
// momentary observation, not admission. Nil context is invalid; a closed or
// zero owner returns ErrInvalidVelocityRecovery.
func (r VelocityRecovery) CheckTopology(ctx context.Context) error {
	if r.state == nil || r.state.transport == nil || ctx == nil {
		return risk.ErrInvalidVelocityRecovery
	}
	return r.state.transport.checkTopology(ctx, time.Now)
}

func (t *nativeTransport) checkTopology(ctx context.Context, now func() time.Time) error {
	t.mu.Lock()
	closed := t.closed
	t.mu.Unlock()
	if closed {
		return risk.ErrInvalidVelocityRecovery
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	p := &t.topologyProbe
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.at.IsZero() && now().Sub(p.at) < topologyProbeInterval {
		return p.result
	}
	var result error
	if t.router != nil {
		result = t.router.check(ctx)
	} else {
		result = t.probeTopology(ctx)
	}
	if ctx.Err() != nil {
		// The caller's own cancellation says nothing about the endpoint.
		return ctx.Err()
	}
	if errors.Is(result, risk.ErrInvalidVelocityRecovery) {
		return result
	}
	p.at, p.result = now(), result
	return result
}

// probeTopology counts as active work, so Close cancels it and joins it.
func (t *nativeTransport) probeTopology(ctx context.Context) error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return risk.ErrInvalidVelocityRecovery
	}
	t.active++
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.active--
		if t.active == 0 && t.cleanupComplete {
			close(t.drained)
		}
		t.mu.Unlock()
	}()
	bounded, cancel := context.WithTimeout(ctx, min(t.config.timeout, topologyProbeTimeout))
	defer cancel()
	stopLifetime := context.AfterFunc(t.lifetime, cancel)
	defer stopLifetime()
	cell, err := t.open(bounded)
	if err != nil {
		return ErrUnavailable
	}
	defer cell.close()
	done := make(chan struct{})
	stop := context.AfterFunc(bounded, func() { _ = cell.raw.Close(); close(done) })
	defer stopCallback(stop, done)
	values, err := cell.eval(nativeProfileScript, nil, profileArgs(t.config))
	interleave(func(h *interleavings) func() { return h.probed })
	if err != nil || bounded.Err() != nil {
		return ErrUnavailable
	}
	if len(values) == 2 && values[0] == "unavailable" {
		return fmt.Errorf("risk/valkey: endpoint does not match the %s profile: %w", t.config.topology, ErrUnavailable)
	}
	// The same structural validation as every operation's profile check, so
	// a reply the owner would reject cannot pass the probe.
	if _, ok := parseProfile(t.config.topology, values); !ok {
		return fmt.Errorf("risk/valkey: endpoint does not match the %s profile: %w", t.config.topology, ErrUnavailable)
	}
	return nil
}
