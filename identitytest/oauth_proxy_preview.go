package identitytest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// Reference exposes this fixed opt-in path (http.OAuthPreviewRelayPath).
// The v1 fragment carries at most 8192 encrypted bytes (http/oauth/proxy_handoff.go).
const oauthProxyPreviewPath = "/oauth2/preview/complete"
const maximumOAuthProxyPreviewEnvelope = 8192

// OAuthProxyPreviewPreauthRequest selects the public oauth-proxy browser
// preauth method, not provider authorization or production proxy initiation.
// Client and Origin use PasswordLoginRequest's verified loopback TLS and
// isolated browser-jar profile. PreviewOrigin is the explicitly configured
// canonical DNS HTTPS deployment origin, using PasskeyLoginRequest's fixture
// routing profile. Only Host and Origin change; TLS and cookies remain bound
// to the physical loopback listener. Do not mutate inputs or client configuration
// concurrently. Remember is nil for the native default or an explicit choice.
type OAuthProxyPreviewPreauthRequest struct {
	Client        *http.Client
	Origin        string
	PreviewOrigin string
	Remember      *bool
}

// Format withholds borrowed client and browser configuration.
func (OAuthProxyPreviewPreauthRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthProxyPreviewPreauthRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed fixture custody.
func (OAuthProxyPreviewPreauthRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_serialization"}
}

// MarshalText denies implicit textual export of borrowed fixture custody.
func (OAuthProxyPreviewPreauthRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_serialization"}
}

// OAuthProxyPreviewHandoffRequest selects one original encrypted v1 fragment
// handoff for the same preview browser. Client, Origin and PreviewOrigin have
// OAuthProxyPreviewPreauthRequest's custody rules. FlowID must be the canonical
// original committed preauth flow. Location is the unchanged original production
// handoff Location, exactly PreviewOrigin+/oauth2/preview/complete followed by
// #identity-proxy-v1.<flow>.<canonical unpadded base64url encrypted envelope>.
// It is bounded syntax, not proof: native preview completion still authenticates
// the encrypted result, browser binding and one-time use. Never log Location.
type OAuthProxyPreviewHandoffRequest struct {
	Client        *http.Client
	Origin        string
	PreviewOrigin string
	FlowID        identity.PreAuthTransactionID
	Location      string
}

// Format withholds the original encrypted handoff and browser custody.
func (OAuthProxyPreviewHandoffRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthProxyPreviewHandoffRequest([REDACTED])")
}

// MarshalJSON denies implicit export of original handoff custody.
func (OAuthProxyPreviewHandoffRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_serialization"}
}

// MarshalText denies implicit textual export of original handoff custody.
func (OAuthProxyPreviewHandoffRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_proxy_preview_serialization"}
}

// IdentitytestOAuthProxyPreviewPreauth sends exactly one public
// POST /v1/session/preauth-issue with method oauth-proxy and the original
// remember choice. It is unavailable outside tests. It creates no deployment
// authority, provider registration or trusted Start inputs. Before proceeding,
// the caller must inspect the original response for committed issuance, resolve
// the genuine browser/device binding, and invoke the supported trusted
// FeatureSet.StartOAuthProxyPreview bridge. That bridge is not an HTTP endpoint.
//
// Both preview helpers return the original unread native response, including
// denials and redirects. Nil error means HTTP completed, not authentication or
// commitment. They use the original jar, never follow redirects, visit providers
// or production callbacks, retry, or manufacture credentials. All IO and response
// reads share an eight-second maximum; earlier context/client deadlines win.
// The caller owns prompt body closure. Test cleanup closes it, cancels remaining
// IO and closes only cloned idle connections. Errors contain fixed field names
// or context errors, never URLs, cookies, handoffs or transport diagnostics.
// Do not log or serialize the response: Request retains original browser custody.
func IdentitytestOAuthProxyPreviewPreauth(owner testing.TB, ctx context.Context, req OAuthProxyPreviewPreauthRequest) (*http.Response, error) {
	if req.Remember != nil {
		remember := *req.Remember
		req.Remember = &remember
	}
	body, err := json.Marshal(struct {
		Method   string `json:"method"`
		Remember *bool  `json:"remember,omitempty"`
	}{"oauth-proxy", req.Remember})
	if err != nil {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_preview"}
	}
	return oauthProxyPreviewPost(owner, ctx, req.Client, req.Origin, req.PreviewOrigin, "/v1/session/preauth-issue", body)
}

// IdentitytestOAuthProxyPreviewHandoff posts exactly the original fragment's
// {flow,envelope} to the fixed preview completion path, using the original
// browser jar. It never requests Location or transmits its fragment in a URL,
// query, Referer, credential header or production request. The caller must
// obtain Location from the actual controlled provider and production callback
// journey, after trusted Start. This client does not execute the landing script
// or navigate to success. It follows Preauth's response/resource rules; only
// native completion establishes whether a session committed. Preserve native
// source, session, one-use and replay assertions in the consuming journey.
func IdentitytestOAuthProxyPreviewHandoff(owner testing.TB, ctx context.Context, req OAuthProxyPreviewHandoffRequest) (*http.Response, error) {
	invalid := identity.InvalidInputError{Field: "oauth_proxy_preview"}
	if len(req.PreviewOrigin) > 256 || len(req.Location) > 256+len(oauthProxyPreviewPath)+len("#identity-proxy-v1.")+22+1+base64.RawURLEncoding.EncodedLen(maximumOAuthProxyPreviewEnvelope) {
		return nil, invalid
	}
	if _, err := identity.ParsePreAuthTransactionID(string(req.FlowID)); err != nil {
		return nil, invalid
	}
	prefix := req.PreviewOrigin + oauthProxyPreviewPath + "#identity-proxy-v1." + string(req.FlowID) + "."
	encoded, matches := strings.CutPrefix(req.Location, prefix)
	if !matches || len(encoded) < 2 || len(encoded) > base64.RawURLEncoding.EncodedLen(maximumOAuthProxyPreviewEnvelope) {
		return nil, invalid
	}
	envelope, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	defer clear(envelope)
	if err != nil || len(envelope) < 1 || len(envelope) > maximumOAuthProxyPreviewEnvelope || base64.RawURLEncoding.EncodeToString(envelope) != encoded {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		Flow     identity.PreAuthTransactionID `json:"flow"`
		Envelope string                        `json:"envelope"`
	}{req.FlowID, encoded})
	if err != nil {
		return nil, invalid
	}
	return oauthProxyPreviewPost(owner, ctx, req.Client, req.Origin, req.PreviewOrigin, oauthProxyPreviewPath, body)
}

func oauthProxyPreviewPost(owner testing.TB, ctx context.Context, original *http.Client, origin, previewOrigin, path string, body []byte) (*http.Response, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, identity.InvalidInputError{Field: "owner"}
	}
	owner.Helper()
	if ctx == nil {
		return nil, identity.InvalidInputError{Field: "context"}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	invalid := identity.InvalidInputError{Field: "oauth_proxy_preview"}
	if _, _, err := validateLoginClient(original, origin); err != nil {
		return nil, invalid
	}
	route, transport, err := newPasskeyReferenceRoute(original, origin, previewOrigin)
	if err != nil {
		return nil, invalid
	}
	// Retain the existing verified loopback HTTP/1-only profile, rejecting
	// protocol opt-ins before Clone could initialize caller-owned HTTP/2 state.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, original, transport)
	// Go 1.27 keys Client.Jar on Request.Host, which here is the logical
	// preview. Reuse the passkey fixture's explicit physical jar custody.
	client.Jar = nil
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			owned.CloseIdleConnections()
		}
	}()
	response, err := passkeyLoginPOST(ctx, client, original.Jar, route, path, body, "")
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	original.Jar.SetCookies(&route.endpoint, response.Cookies())
	owner.Cleanup(func() { _ = response.Body.Close() })
	handedOff = true
	return response, nil
}
