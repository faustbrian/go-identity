package session

// NewAssertionOneTapStartPreAuthIssuer selects the exact configured generic
// provider/client for callback-only One Tap initiation. It retains the original
// nonce, five-minute browser flow and commit-gated cookie owner; it performs no
// provider verification or storage. Existing Google-only constructors are unchanged.
func NewAssertionOneTapStartPreAuthIssuer(executor PreAuthIssuanceExecutor, c PreAuthIssuerConfig, selected PreAuthProviderBinding) (*PreAuthIssuer, error) {
	return newProviderPreAuthIssuer(executor, c, selected, OneTapStartPreAuthOperation())
}
