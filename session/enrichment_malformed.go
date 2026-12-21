package session

// EnrichmentMalformedOutputError classifies rejected successful display output
// from the opt-in snapshot profile. It wraps ErrUnavailable for errors.Is,
// contains no callback data, and cannot be suppressed by EnrichmentOmit when
// propagated through another EnrichmentService. Cancellation takes precedence.
// Legacy EnrichmentService's own malformed output retains exact ErrUnavailable
// equality; use errors.Is/As for the additive snapshot classification.
type EnrichmentMalformedOutputError struct{}

// Error returns the original redacted unavailable message.
func (EnrichmentMalformedOutputError) Error() string { return ErrUnavailable.Error() }

// Unwrap preserves the existing unavailable classification without display data.
func (EnrichmentMalformedOutputError) Unwrap() error { return ErrUnavailable }

func (EnrichmentMalformedOutputError) malformedEnrichmentOutput() {}
