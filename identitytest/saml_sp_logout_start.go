package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SAMLSPLogoutStartRequest selects one installed opt-in SAML provider's original
// browser SP logout START. Client and Origin use PasswordLoginRequest's physical
// verified-loopback TLS profile, restricted to HTTP/1. ReferenceOrigin is the
// same Origin or the fixture's exact configured HTTPS DNS origin, used only for
// HTTP Host and Origin; TLS and cookie lookup stay at the physical Origin.
//
// Browser borrows the original authenticated browser's concrete *cookiejar.Jar.
// The selected native profile has exactly its ordinary __Host- session cookie
// and __Host-identity_csrf cookie at Origin. CSRF is that original synchronizer;
// RequestKey and FinalRedirect preserve the original intent. The server alone
// authenticates the cookies and key, selects the local session, revokes it and
// reserves any installed IdP Redirect. No provider credentials are needed here.
//
// ProviderID is a 1..128-byte ASCII alphanumeric, underscore or hyphen path ID.
// FinalRedirect is an exact HTTPS URL at ReferenceOrigin, including its original
// path/query, not this provider's logout route. Native allowlisting remains
// authoritative. Keep all inputs for any explicit same-key recovery; never
// mutate the borrowed clients, jar or inputs during the call.
type SAMLSPLogoutStartRequest struct {
	Client          *http.Client
	Origin          string
	ReferenceOrigin string
	Browser         *http.Client
	ProviderID      string
	FinalRedirect   string
	CSRF            string
	RequestKey      string
}

// Format withholds original browser custody, synchronizer, key and intent.
func (SAMLSPLogoutStartRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SAMLSPLogoutStartRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (SAMLSPLogoutStartRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "saml_sp_logout_start_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (SAMLSPLogoutStartRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "saml_sp_logout_start_serialization"}
}

// IdentitytestSAMLSPLogoutStart sends exactly one keyed POST
// /saml2/{ProviderID}/logout containing only finalRedirect, with the original
// browser's cookie pair, CSRF and configured Origin. It is unavailable outside
// tests. It neither follows the IdP Redirect nor parses, signs or sends SAML.
// No request is automatically repeated, no original browser state is updated,
// and response cookies/synchronizers are never adopted, including deletions.
//
// The original response is returned unread and untranslated, including denial,
// local-only, redirect and unknown outcomes. Nil error means HTTP completed,
// not that local revocation committed or SAML logout completed. The caller must
// inspect the native localRevocation projection, cookies and subsequent state.
// Promptly close the body; never log or serialize the response, whose Request
// retains the original cookies, CSRF, key and final continuation.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Cleanup closes the body, cancels remaining IO and
// closes only cloned idle connections, not caller clients/jars or server state.
// Errors contain fixed text or original context errors, never transport details,
// URLs, cookies, synchronizers, keys or response data. Failure proves no rollback.
func IdentitytestSAMLSPLogoutStart(owner testing.TB, ctx context.Context, req SAMLSPLogoutStartRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "saml_sp_logout_start"}
	route, transport, err := newUsernameRenameRoute(req.Client, req.Origin, req.ReferenceOrigin)
	if err != nil {
		return nil, invalid
	}
	// Transport.Clone may initialize the source's HTTP/2 state. Reject opt-ins
	// first, preserving the original verified transport for caller-owned recovery.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	body, err := samlSPLogoutStartBody(req, route)
	if err != nil {
		return nil, invalid
	}
	cookies, err := samlSPLogoutStartCookies(req, &route.endpoint)
	if err != nil {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+"/saml2/"+req.ProviderID+"/logout", bytes.NewReader(body))
	if err != nil || route.apply(request) != nil {
		return nil, invalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	request.Header.Set("Idempotency-Key", req.RequestKey)
	for i := range cookies {
		request.AddCookie(&cookies[i])
	}
	// Native same-key recovery, not net/http's connection replay machinery,
	// owns any repeat after this original START may have committed revocation.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	handedOff = true
	return response, nil
}

func samlSPLogoutStartBody(req SAMLSPLogoutStartRequest, route passkeyReferenceRoute) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "saml_sp_logout_start"}
	if len(req.ProviderID) == 0 || len(req.ProviderID) > 128 {
		return nil, invalid
	}
	for i := range len(req.ProviderID) {
		c := req.ProviderID[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return nil, invalid
		}
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	// Match http/sso/saml_logout_start.go's closed input and exact SP-origin
	// continuation. This checks shape only; it cannot grant native allowlisting.
	if len(req.FinalRedirect) == 0 || len(req.FinalRedirect) > 8192 || strings.ContainsAny(req.FinalRedirect, "\r\n\t#") {
		return nil, invalid
	}
	final, err := url.Parse(req.FinalRedirect)
	if err != nil || final.Scheme != "https" || final.Host == "" || final.User != nil || final.Opaque != "" || final.ForceQuery || final.String() != req.FinalRedirect || final.Scheme+"://"+final.Host != route.origin || final.Path == "/saml2/"+req.ProviderID+"/logout" {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		FinalRedirect string `json:"finalRedirect"`
	}{req.FinalRedirect})
	if err != nil || len(body) > 8192 {
		return nil, invalid
	}
	return body, nil
}

func samlSPLogoutStartCookies(req SAMLSPLogoutStartRequest, origin *url.URL) ([]http.Cookie, error) {
	invalid := identity.InvalidInputError{Field: "saml_sp_logout_start"}
	if req.Browser == nil {
		return nil, invalid
	}
	jar, ok := req.Browser.Jar.(*cookiejar.Jar)
	if !ok || jar == nil {
		return nil, invalid
	}
	// The native original-browser fixture explicitly requires exactly this
	// two-cookie profile (reference/enterprise_saml_sp_logout_https_integration_test.go).
	// Borrow request values once, without adopting, renewing or updating the jar.
	original := jar.Cookies(origin)
	if len(original) != 2 {
		return nil, invalid
	}
	cookies := make([]http.Cookie, 0, 2)
	seenCSRF, seenSession := false, false
	for _, cookie := range original {
		if cookie == nil || cookie.Valid() != nil || len(cookie.Name) > 128 || len(cookie.Value) == 0 || len(cookie.Value) > maximumSessionCookieValueBytes {
			return nil, invalid
		}
		if cookie.Name == "__Host-identity_csrf" {
			if seenCSRF || cookie.Value != req.CSRF {
				return nil, invalid
			}
			seenCSRF = true
		} else {
			if seenSession || !strings.HasPrefix(cookie.Name, "__Host-") || !isOriginalAuditReadCookie(cookie.Name) || cookie.Name == "__Host-identity_device" {
				return nil, invalid
			}
			seenSession = true
		}
		cookies = append(cookies, http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	if !seenCSRF || !seenSession {
		return nil, invalid
	}
	return cookies, nil
}
