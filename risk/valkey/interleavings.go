package valkey

import "sync/atomic"

// interleavingHooks lets tests run code at points no real timing can order:
// a cancellation landing between two adjacent checks that no caller-visible
// step separates. Every hook is nil outside tests. Tests that set them must
// not run in parallel with any other test of this package.
var interleavingHooks atomic.Pointer[interleavings]

type interleavings struct {
	dispatchBounded func() // dispatch: after deriving the bounded context, before its check
	opened          func() // runScript: after opening a connection, before the deadline check
}

// interleave runs the hook pick selects, when tests installed one.
func interleave(pick func(*interleavings) func()) {
	if h := interleavingHooks.Load(); h != nil {
		if f := pick(h); f != nil {
			f()
		}
	}
}
