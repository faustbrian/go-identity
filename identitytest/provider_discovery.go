package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// ProviderDiscoveryRequest selects one public configured login-provider page.
// Client and Origin use OrganizationGetRequest's canonical verified loopback
// TLS profile, restricted to HTTP/1. Limit is mandatory, from 1 through 100.
// Cursor is empty for the first page or an original opaque server continuation
// of at most 512 ASCII letters, digits, underscores or hyphens. It is not decoded
// or normalized; the server validates its native representation and catalog
// scope. Continue with the same configured catalog and limit. Discovery reports
// configured modes, not user eligibility, authentication or provider availability.
// No credentials, tenant, subject or provider override is accepted. Do not mutate
// inputs or client configuration during the request or response lifetime.
type ProviderDiscoveryRequest struct {
	Client *http.Client
	Origin string
	Limit  uint16
	Cursor string
}

// Format withholds borrowed client, fixture and continuation custody.
func (ProviderDiscoveryRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.ProviderDiscoveryRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed fixture and continuation data.
func (ProviderDiscoveryRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "provider_discovery_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (ProviderDiscoveryRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "provider_discovery_serialization"}
}

// IdentitytestProviderDiscovery sends one anonymous bodyless
// GET /v1/oauth/provider-list with only the required native limit and optional
// original opaque cursor. It is unavailable outside tests. It never uses the
// caller's jar, adopts response cookies, sends bearer, Origin, CSRF or idempotency
// metadata, follows redirects or pagination, automatically retries or accesses
// native storage. Each page requires an explicit call and consumes native quota.
//
// The original verified HTTPS response is returned unread and untranslated,
// including empty pages, continuations, denials, quota responses and redirects.
// A nil error means HTTP completed, not that discovery succeeded. The caller
// must interpret the native response and promptly close its body. Never log or
// serialize the response: its Request retains fixture and continuation data.
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections; caller configuration is unchanged.
// Errors contain fixed text or original context errors, never URLs, cursors or
// response bodies. Parallel calls own independent IO and cleanup.
func IdentitytestProviderDiscovery(owner testing.TB, ctx context.Context, req ProviderDiscoveryRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "provider_discovery"}
	// Retain the existing toolkit's bounded opaque cursor wire profile. Native
	// providers.ParseCursor owns canonical encoding and catalog authentication.
	if req.Limit < 1 || req.Limit > 100 || !validAPIKeyListCursor(req.Cursor) {
		return nil, invalid
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Reject protocol opt-ins before Clone initializes caller transport state.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	query := url.Values{"limit": {strconv.FormatUint(uint64(req.Limit), 10)}}
	if req.Cursor != "" {
		query.Set("cursor", req.Cursor)
	}
	endpoint.Path, endpoint.RawQuery = "/v1/oauth/provider-list", query.Encode()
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
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, invalid
	}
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
