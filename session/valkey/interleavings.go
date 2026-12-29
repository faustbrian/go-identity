package sessionvalkey

import (
	"net"
	"sync/atomic"
)

// interleavingHooks lets tests run code at points no real network can time:
// after the TCP dial, given the socket set an abort closes; after the socket
// is registered, given the raw socket; and after a command's reply arrived,
// before its context is checked. All are nil outside tests. Tests that set
// them must not run in parallel with any other test of this package.
var interleavingHooks atomic.Pointer[interleavings]

type interleavings struct {
	afterDial   func(*socketSet)
	registered  func(net.Conn)
	commandDone func()
}

func loadInterleavings() *interleavings { return interleavingHooks.Load() }
