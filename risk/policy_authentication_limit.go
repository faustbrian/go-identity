package risk

import "maps"

// TightenAuthenticationLimit returns the immediate immutable policy successor
// with a strictly lower positive Authentication attempt limit. Every other
// profile, counter dimension/window, evidence lifetime, required-signal order,
// HIBP setting and optional admission arm remains unchanged. It performs no IO,
// key rotation, window reset, current selection or evidence renewal.
//
// This finite trusted configuration operation is not a request override or
// native permission. The native policy owner must authorize and atomically
// select the exact predecessor/successor while preserving current key custody.
// Zero policy, zero/non-tightening limit and version overflow return a zero
// policy with ErrInvalidPolicy. Concurrent reads and independent calls are safe.
func (p Policy) TightenAuthenticationLimit(limit uint64) (Policy, error) {
	if p.state == nil || p.state.version == ^uint64(0) {
		return Policy{}, ErrInvalidPolicy
	}
	profile := p.state.profiles[Authentication]
	if limit == 0 || limit >= profile.Limit {
		return Policy{}, ErrInvalidPolicy
	}
	next := *p.state
	next.version++
	next.profiles = maps.Clone(p.state.profiles)
	profile.Limit = limit
	next.profiles[Authentication] = profile
	return Policy{state: &next}, nil
}
