package hibp

import "context"

// ResetCache performs physical maintenance of this Client's private cache: it
// releases retained ranges, cancels/detaches old flights and prevents their later
// publication or returning as current evidence. It does not close the client,
// change configuration, renew provider freshness or authorize a durable reset.
// The native operation/selected consumer must authenticate current authority
// before invoking it; a local cache generation is not a lifecycle receipt.
//
// No callback, clock read or network IO runs under the cache lock. Cancelled
// admission leaves the cache unchanged. Closed/zero clients reject. Calling
// goroutines retain their own cancellation and must be joined before shutdown.
func (c *Client) ResetCache(ctx context.Context) error {
	if c == nil || c.http == nil {
		return ErrInvalidConfiguration
	}
	if ctx == nil {
		return ErrInvalidRequest
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrClosed
	}
	c.generation = new(cacheGeneration)
	clear(c.cache)
	c.lru.Init()
	c.cacheBytes = 0
	for prefix, f := range c.flights {
		delete(c.flights, prefix)
		f.cancel()
	}
	// running is not reduced here: cancellation-draining work still counts
	// toward MaxWaiters, so repeated resets cannot bypass resource admission.
	return nil
}
