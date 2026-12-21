package magiclink

import identity "github.com/faustbrian/go-identity"

// SignupDisabledError denotes a deployment-wide refusal of SignupIfAllowed
// before identifier parsing, account lookup or durable request admission. It
// reveals no recipient state. It does not classify an issued callback or imply
// that signin-only requests are disabled.
type SignupDisabledError struct{}

// Error returns a stable redacted policy classification.
func (SignupDisabledError) Error() string { return "magiclink: signup disabled" }

// Unwrap preserves the existing native invalid-input classification for callers
// that have not adopted the more specific deployment-policy result.
func (SignupDisabledError) Unwrap() error {
	return identity.InvalidInputError{Field: "magiclink_signup_disabled"}
}
