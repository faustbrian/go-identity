package oauth

import (
	"context"
	"fmt"
	"net/url"
	"slices"
)

// maxPostLogoutRedirectURIs bounds the exact post-logout redirect allowlist.
const maxPostLogoutRedirectURIs = 8

// validLogout accepts an absent logout profile, or an explicit HTTPS
// end_session_endpoint with an exact, unique HTTPS redirect allowlist.
func validLogout(endpoint string, redirects []string) bool {
	if endpoint == "" {
		return len(redirects) == 0
	}
	if !httpsURL(endpoint) || len(redirects) > maxPostLogoutRedirectURIs {
		return false
	}
	seen := make(map[string]bool, len(redirects))
	for _, r := range redirects {
		if !httpsURL(r) || seen[r] {
			return false
		}
		seen[r] = true
	}
	return true
}

// LogoutRequest is the exact trusted RP-Initiated Logout redirect. Zero is
// invalid. URL access transfers the one-use logout state to the browser;
// callers must not log, persist or reuse it outside the bound native flow.
type LogoutRequest struct{ url string }

// URL returns the exact end-session redirect, or empty for zero values.
func (r LogoutRequest) URL() string { return r.url }

// Format redacts the logout state.
func (LogoutRequest) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("oauth.LogoutRequest(redacted)"))
}

// MarshalJSON refuses accidental logout-state serialization.
func (LogoutRequest) MarshalJSON() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// MarshalText refuses accidental logout-state serialization.
func (LogoutRequest) MarshalText() ([]byte, error) { return nil, failure(InvalidInput, nil) }

// OIDCLogout builds the RP-Initiated Logout 1.0 redirect from a selected
// profile: its end_session_endpoint with client_id, state and, when given,
// post_logout_redirect_uri. The redirect must equal one allowlisted value byte
// for byte; any other value is InvalidInput, never a redirect. A profile with
// no end_session_endpoint is Refused: the caller's logout stays local-only.
// State must be a canonical 32-byte encoding from the caller's transaction.
//
// No id_token_hint is sent, because no ID token is retained after sign-in.
// RP-Initiated Logout permits client_id instead, but a provider that requires
// id_token_hint rejects the request at its endpoint; the local logout has then
// already happened, so from the provider's side it behaves as local-only.
func OIDCLogout(ctx context.Context, profile ProviderProfile, state, postLogoutRedirectURI string) (LogoutRequest, error) {
	if ctx == nil || !canonical32(state) || !visible(profile.ClientID, 1, 1024) || !validLogout(profile.EndSessionEndpoint, profile.PostLogoutRedirectURIs) {
		return LogoutRequest{}, failure(InvalidInput, ctx)
	}
	if postLogoutRedirectURI != "" && !slices.Contains(profile.PostLogoutRedirectURIs, postLogoutRedirectURI) {
		return LogoutRequest{}, failure(InvalidInput, ctx)
	}
	if profile.EndSessionEndpoint == "" {
		return LogoutRequest{}, failure(Refused, ctx)
	}
	if ctx.Err() != nil {
		return LogoutRequest{}, failure(Unavailable, ctx)
	}
	q := url.Values{"client_id": {profile.ClientID}, "state": {state}}
	if postLogoutRedirectURI != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirectURI)
	}
	return LogoutRequest{profile.EndSessionEndpoint + "?" + q.Encode()}, nil
}
