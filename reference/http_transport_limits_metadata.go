package reference

import "time"

// HTTPTransportLimitsMetadata is a detached, scalar-only view of the shared
// ordinary HTTP limits validated at Reference router construction. It does not
// describe raw HTTP server bounds, per-route decoder or protocol stream limits,
// or readiness to serve requests.
type HTTPTransportLimitsMetadata struct {
	// MaximumParsedHeaderBytes bounds headers in the parsed request representation,
	// not raw wire header bytes or the underlying HTTP server's header limit.
	MaximumParsedHeaderBytes uint32
	// MaximumURLBytes bounds the represented request URI and URL components.
	MaximumURLBytes uint32
	// MaximumBodyBytes is the ordinary request body bound, not a special
	// protocol stream bound (such as SCIM Bulk).
	MaximumBodyBytes uint64
	// MaximumDecodedBytes bounds ordinary decoded bytes, not a separate
	// route's decoder or its native protocol policy.
	MaximumDecodedBytes uint64
	// MaximumFields is the ordinary decoder's shared field limit. JSON counts
	// object members and array elements together across all nesting levels.
	MaximumFields uint32
	// MaximumDepth is the ordinary JSON decoder's nesting limit.
	MaximumDepth uint32
	// HandlerTimeout is the validated router deadline budget, not the probe
	// budget, connection deadlines, or a guarantee of handler completion.
	HandlerTimeout time.Duration
}

// HTTPTransportLimitsMetadata returns the immutable bounds retained from the
// successfully constructed Reference router. A false result means no router
// was constructed. Copies are safe for concurrent reads even after the graph
// closes. No probes, callbacks, network I/O or configuration handles are exposed.
func (s *Server) HTTPTransportLimitsMetadata() (HTTPTransportLimitsMetadata, bool) {
	if s == nil || s.handlerTimeout == 0 {
		return HTTPTransportLimitsMetadata{}, false
	}
	limits := s.httpTransportLimits
	return HTTPTransportLimitsMetadata{
		MaximumParsedHeaderBytes: limits.MaximumHeaderBytes,
		MaximumURLBytes:          limits.MaximumURLBytes,
		MaximumBodyBytes:         limits.MaximumBodyBytes,
		MaximumDecodedBytes:      limits.MaximumDecodedBytes,
		MaximumFields:            limits.MaximumFields,
		MaximumDepth:             limits.MaximumDepth,
		HandlerTimeout:           s.handlerTimeout,
	}, true
}
