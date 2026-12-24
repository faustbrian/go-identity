package postgres

import (
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/session"
)

// The anonymous original command remains the browser, never the discovered
// account. The selected native reset owner separately fences the exact verified
// recipient/credential/factor before code generation and at commit. This scope
// binds its real subject without turning discovery into a login or proof.
func emailOTPResetSendFlow(binding identity.CommandBinding, continuation otp.Continuation, at, until time.Time) bool {
	if binding.ValidateFor(identity.OTPPasswordResetRequestOperation()) != nil || binding.RecordID != "" || !nativeTime(at) || !nativeTime(until) || !until.After(at) {
		return false
	}
	b, err := continuation.Bindings()
	if err != nil || !issuanceScopeMatches(binding, b.Scope) || b.RememberPolicy != (session.RememberPolicy{}) {
		return false
	}
	original, bound := b.Authorization.PreAuthTransaction()
	f, err := original.Bindings()
	if !bound || err != nil || f.Binding.ID != identity.PreAuthTransactionID(binding.AnonymousFlowID) ||
		f.Binding.Intent.TenantID != binding.TenantID || f.Binding.Intent.Purpose != session.PreAuthEmailOTPPasswordRecovery ||
		f.Binding.Intent.Action != session.EmailOTPPasswordRecoveryAction || f.Binding.Intent.PolicyID != binding.PolicyID ||
		f.Binding.Intent.PolicyVersion != binding.PolicyVersion || f.Binding.Intent.Remember != (session.RememberPolicy{}) ||
		f.Binding.Intent.IdentifierBinding == ([32]byte{}) || f.Binding.Intent.CallbackURL != "" {
		return false
	}
	return stampedWithinFlow(at, f.Binding.IssuedAt) && !until.After(f.Binding.ExpiresAt)
}
