package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// SCIMGroupGetRequest selects one existing managed SCIM Group over the
// canonical verified loopback HTTPS profile of PasswordLoginRequest, without
// its cookie jar requirement. Client must permit HTTP/1.1 without opting into
// HTTP/2. ResourceID is an original unescaped 1..128-byte unreserved segment,
// excluding dot, dot-dot and .search. Projection scalars are encoded once;
// native schema and current managed authority remain server-owned.
//
// Bearer is the original opaque issued managed SCIM bearer, without its scheme;
// empty explicitly probes anonymous native denial, never ambient cookies.
// Do not mutate inputs or client configuration during the call/response.
type SCIMGroupGetRequest struct {
	Client             *http.Client
	Origin             string
	Bearer             string
	ResourceID         string
	Attributes         string
	ExcludedAttributes string
}

// Format withholds borrowed bearer, selectors and client custody.
func (SCIMGroupGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SCIMGroupGetRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed custody.
func (SCIMGroupGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_group_read_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (SCIMGroupGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_group_read_serialization"}
}

// SCIMGroupListRequest selects one native managed Group page. Client, Origin
// and Bearer have SCIMGroupGetRequest's custody rules. Scalars are original
// native values, not locally parsed filters or projections. Empty strings and
// nil integer pointers are omitted; nonnil StartIndex and Count preserve zero
// and negative RFC values for native normalization. SortOrder, when present,
// is ascending or descending. No automatic page traversal or snapshot is held.
// Each scalar and the complete encoded request URI are bounded at the HTTP
// owner's absolute 8192-byte ceiling; selected native limits may be smaller.
// Do not mutate the pointed-to integers during the call/response.
type SCIMGroupListRequest struct {
	Client             *http.Client
	Origin             string
	Bearer             string
	Filter             string
	SortBy             string
	SortOrder          string
	StartIndex         *int
	Count              *int
	Attributes         string
	ExcludedAttributes string
}

// Format withholds borrowed bearer, selectors and client custody.
func (SCIMGroupListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SCIMGroupListRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed custody.
func (SCIMGroupListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_group_read_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (SCIMGroupListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "scim_group_read_serialization"}
}

// IdentitytestSCIMGroupGet sends one bodyless GET /scim/v2/Groups/{resource_id}
// with the original managed bearer and optional projections. It is unavailable
// outside tests. It creates no authority, decodes no session, uses no cookies
// or Origin header, follows no redirects and retries no request. No writes,
// search, caller scope, conditional/range reads or idempotency keys are selected.
//
// The original verified response, including errors, redirects and exact ETag,
// is returned unread and untranslated. A nil error means HTTP completed, not
// authorization succeeded. Interpret the native response and promptly close its
// body. Never log/serialize it: its Request retains the bearer and selectors.
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Calls own independent cloned transports and ignore
// caller jars and redirect policies. Test cleanup closes bodies, cancels IO and
// closes only owned idle connections. Errors preserve context errors but omit
// credentials, selectors, URLs, response bodies and transport diagnostics.
func IdentitytestSCIMGroupGet(owner testing.TB, ctx context.Context, req SCIMGroupGetRequest) (*http.Response, error) {
	if !validSCIMGroupResourceID(req.ResourceID) {
		return nil, identity.InvalidInputError{Field: "scim_group_read"}
	}
	query := url.Values{}
	query.Set("attributes", req.Attributes)
	query.Set("excludedAttributes", req.ExcludedAttributes)
	return scimGroupRead(owner, ctx, req.Client, req.Origin, req.Bearer, "/scim/v2/Groups/"+req.ResourceID, query)
}

// IdentitytestSCIMGroupList sends one bodyless GET /scim/v2/Groups with only
// the selected native filter, sort, page and projection scalars. It follows
// IdentitytestSCIMGroupGet's test-only, TLS, no-retry, no-cookie, unread-response,
// deadline, cleanup and redaction rules. Native ListResponse metadata is not
// translated; no ETag or continuation is synthesized and no next page is read.
func IdentitytestSCIMGroupList(owner testing.TB, ctx context.Context, req SCIMGroupListRequest) (*http.Response, error) {
	if req.SortOrder != "" && req.SortOrder != "ascending" && req.SortOrder != "descending" {
		return nil, identity.InvalidInputError{Field: "scim_group_read"}
	}
	query := url.Values{}
	query.Set("filter", req.Filter)
	query.Set("sortBy", req.SortBy)
	query.Set("sortOrder", req.SortOrder)
	query.Set("attributes", req.Attributes)
	query.Set("excludedAttributes", req.ExcludedAttributes)
	if req.StartIndex != nil {
		query.Set("startIndex", strconv.Itoa(*req.StartIndex))
	}
	if req.Count != nil {
		query.Set("count", strconv.Itoa(*req.Count))
	}
	return scimGroupRead(owner, ctx, req.Client, req.Origin, req.Bearer, "/scim/v2/Groups", query)
}

func scimGroupRead(owner testing.TB, ctx context.Context, original *http.Client, origin, bearer, path string, query url.Values) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "scim_group_read"}
	if !validSCIMGroupBearer(bearer) {
		return nil, invalid
	}
	for name, values := range query {
		value := values[0]
		if len(value) > 8192 || !utf8.ValidString(value) {
			return nil, invalid
		}
		if value == "" {
			delete(query, name)
		}
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(original, origin)
	if err != nil {
		return nil, invalid
	}
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	endpoint.Path, endpoint.RawQuery = path, query.Encode()
	// http/decode.go caps every selected network profile at 8192 URL bytes.
	if len(endpoint.RequestURI()) > 8192 {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, original, transport)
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
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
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

func validSCIMGroupResourceID(value string) bool {
	// Match http/scim_user_path.go's canonical resource-segment grammar,
	// which is shared by the committed Group Get router.
	if len(value) == 0 || len(value) > 128 || value == "." || value == ".." || value == ".search" {
		return false
	}
	for i := range len(value) {
		b := value[i]
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.IndexByte("-._~", b) >= 0) {
			return false
		}
	}
	return true
}

func validSCIMGroupBearer(value string) bool {
	// Empty is an explicit anonymous probe. Nonempty values follow the opaque
	// native HTTP bearer grammar, not session.ParseToken or issued-token parsing.
	if value == "" {
		return true
	}
	if len(value) > 8192 || value[0] == '=' {
		return false
	}
	padding := false
	for i := range len(value) {
		b := value[i]
		if b == '=' {
			padding = true
			continue
		}
		if padding || !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.IndexByte("-._~+/", b) >= 0) {
			return false
		}
	}
	return true
}
