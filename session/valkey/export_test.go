package sessionvalkey

import "net"

// ActiveForTest observes the existing synchronization owner, not a test-only
// production hook. It makes cancellation testing wait for actual admission.
func ActiveForTest(c *Cache) bool { return c != nil && len(c.sem) > 0 }

// ActiveSlotsForTest reports whether n operations hold admission slots.
func ActiveSlotsForTest(c *Cache, n int) bool { return c != nil && len(c.sem) == n }

// InterleaveForTest installs, for one test, the interleavings no real network
// can time: closing the socket set after the dial, closing the raw socket
// after registration, and running done after a command's reply arrived.
func InterleaveForTest(t interface{ Cleanup(func()) }, closeSetAfterDial, closeSocketAfterRegister bool, done func()) {
	h := &interleavings{commandDone: done}
	if closeSetAfterDial {
		h.afterDial = func(s *socketSet) { s.close() }
	}
	if closeSocketAfterRegister {
		h.registered = func(raw net.Conn) { _ = raw.Close() }
	}
	interleavingHooks.Store(h)
	t.Cleanup(func() { interleavingHooks.Store(nil) })
}
