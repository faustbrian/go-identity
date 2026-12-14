package phone

import identity "github.com/faustbrian/go-identity"

// ErrSignupBinding denies invalid original signup identifier-binding input.
const ErrSignupBinding NumberError = "identity.phone.signup_binding_invalid"

// SignupIdentifierBinding derives the original public phone-signup pre-auth
// target from an owner-canonical Number, exact tenant and a borrowed deployment-
// owned 32..64-byte identifier key. Trusted initiation retains this commitment
// in session.PreAuthIntent.IdentifierBinding; the native signup workflow must
// recompute and compare it before account discovery or verification work.
// Never accept a browser-selected commitment or reuse a signin/recovery flow.
// This establishes neither phone ownership, signup eligibility, authentication,
// credentials nor persistence, and it enables no signup or session policy.
//
// Framing matches PasswordSigninIdentifierBinding except for the fixed domain
// identity-phone-signup-binding-v1 NUL and action identity.phone.verify.
// It binds the exact comparison-profile version, tenant, action, profile ID,
// metadata revision and canonical E.164. Canonical aliases share the target;
// display spelling is not identity. Retain the selected key/profile throughout
// the original flow's absolute lifetime; rotation and retries do not renew it.
//
// No IO, callbacks or goroutines run. The caller owns the key and keeps it
// immutable during this bounded synchronous call. Invalid input returns zero
// and the redacted ErrSignupBinding sentinel without disclosing number or key.
func SignupIdentifierBinding(number Number, tenant identity.TenantID, key []byte) ([32]byte, error) {
	return signinIdentifierBinding(number, tenant, key, "identity-phone-signup-binding-v1\x00", "identity.phone.verify", ErrSignupBinding)
}
