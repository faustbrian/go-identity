package oauth

import "context"

// cancellationCheckpoint runs immediately before a context check that only
// a concurrent cancellation could otherwise reach, naming its site. It does
// nothing in production; internal tests replace it to cancel at exactly that
// point and pin the outcome the check guarantees.
var cancellationCheckpoint = func(context.Context, string) {}

// The checkpoint sites. A send site precedes the last check before the
// request leaves; its outcome is the not-sent one.
const (
	checkpointOAuth2UserInfoSend  = "oauth2-userinfo-send"
	checkpointOIDCSend            = "oidc-send"
	checkpointRefreshSend         = "refresh-send"
	checkpointRevokeSend          = "revoke-send"
	checkpointProxyRevokeSend     = "proxy-revoke-send"
	checkpointSharedStateBorrow   = "shared-state-borrow"
	checkpointCallbackParse       = "callback-parse"
	checkpointAppleVerified       = "apple-verified"
	checkpointReauthExchanged     = "reauthentication-exchanged"
	checkpointFormPostCodeBorrow  = "form-post-code-borrow"
	checkpointFormPostTokenBorrow = "form-post-token-borrow"
)
