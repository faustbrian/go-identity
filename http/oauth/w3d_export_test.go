package oauthhttp

import "context"

// SetProxyForwardLookupCheckpointForTest replaces the proxy forward lookup
// checkpoint for one test and restores the no-op afterwards.
func SetProxyForwardLookupCheckpointForTest(f func(context.Context)) (restore func()) {
	previous := proxyForwardLookupCheckpoint
	proxyForwardLookupCheckpoint = f
	return func() { proxyForwardLookupCheckpoint = previous }
}
