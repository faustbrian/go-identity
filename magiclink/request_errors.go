package magiclink

import identity "github.com/faustbrian/go-identity"

// SignupDisabledError denotes a deployment-wide refusal of SignupIfAllowed
// before identifier parsing, account lookup or durable request admission. A
// native callback may also return it after current history-access policy and
// complete retained original prospective scope/browser custody are authenticated.
// It reveals no recipient state and never authorizes an old signup policy or
// implies that signin-only requests are disabled.
type SignupDisabledError struct{}

// Error returns a stable redacted policy classification.
func (SignupDisabledError) Error() string { return "magiclink: signup disabled" }

// Unwrap preserves the existing native invalid-input classification for callers
// that have not adopted the more specific deployment-policy result.
func (SignupDisabledError) Unwrap() error {
	return identity.InvalidInputError{Field: "magiclink_signup_disabled"}
}

// FlowRefusedError denotes a request refused before any command exists
// because its origin, callback or browser flow is not admitted: an unknown,
// foreign, expired or mismatched flow. It reveals no recipient state, and a
// retry of the same request can never succeed. A ForbiddenError returned
// after the request's key is reserved is not this refusal.
type FlowRefusedError struct{}

// Error returns a stable redacted classification.
func (FlowRefusedError) Error() string { return "magiclink: request flow refused" }

// Unwrap preserves the native forbidden classification for callers that have
// not adopted the more specific pre-command refusal.
func (FlowRefusedError) Unwrap() error { return identity.ForbiddenError{} }
