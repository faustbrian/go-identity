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

// EmailAddressGetRequest selects one native self email-address record. Client
// and Origin use PasswordLoginRequest's canonical verified loopback TLS profile.
// Session is an adopted original ordinary cookie; nil explicitly selects an
// anonymous denial probe. The caller's Client.Jar is never used. AddressID uses
// identity.ParseIdentifierID's exact grammar, without normalization or an owner
// override. Inputs and client configuration must not be mutated concurrently.
type EmailAddressGetRequest struct {
	Client    *http.Client
	Origin    string
	Session   *SessionFixture
	AddressID string
}

// Format withholds session custody, address selection and client configuration.
func (EmailAddressGetRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.EmailAddressGetRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed session and selection data.
func (EmailAddressGetRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "email_address_get_serialization"}
}

// MarshalText denies implicit textual export of borrowed session custody.
func (EmailAddressGetRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "email_address_get_serialization"}
}

// EmailAddressListRequest selects one native self email-address page using
// EmailAddressGetRequest's isolated-cookie, verified-loopback profile. Limit
// zero omits the optional query and leaves the native default (25) unchanged;
// otherwise it is 1..100. Empty Cursor omits the optional query; a nonempty
// opaque native continuation of at most 512 bytes is escaped and copied exactly,
// never decoded, normalized or traversed. Server policy authorizes every page.
type EmailAddressListRequest struct {
	Client  *http.Client
	Origin  string
	Session *SessionFixture
	Limit   uint32
	Cursor  string
}

// Format withholds session custody, page selection and client configuration.
func (EmailAddressListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.EmailAddressListRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed session and selection data.
func (EmailAddressListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "email_address_list_serialization"}
}

// MarshalText denies implicit textual export of borrowed session custody.
func (EmailAddressListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "email_address_list_serialization"}
}

// IdentitytestEmailAddressGet sends one bodyless GET /v1/email/address-get
// with the exact addressID and original isolated ordinary cookie. It is
// unavailable outside tests. It creates no authority and sends no administrative
// selector, bearer, key or CSRF proof. It follows no redirect and makes no helper
// retry. Nil error means HTTP completed, not that the server authorized a read.
//
// The original response is returned unread and untouched, including denials
// and redirects. The caller must interpret native results and promptly close
// the body. Never log or serialize the response: its Request retains the cookie
// and address selection. Response cookies are observable but never adopted.
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, purges owned cookie
// copies, cancels remaining IO and closes only cloned idle connections. It does
// not modify the caller's client/jar or sign out the server session. Errors omit
// transport details, URLs, credentials, selection data and response bodies.
func IdentitytestEmailAddressGet(owner testing.TB, ctx context.Context, req EmailAddressGetRequest) (*http.Response, error) {
	return sendEmailAddressRead(owner, ctx, req.Client, req.Origin, req.Session, "/v1/email/address-get", func() (url.Values, error) {
		if _, err := identity.ParseIdentifierID(req.AddressID); err != nil {
			return nil, identity.InvalidInputError{Field: "email_address_get"}
		}
		return url.Values{"addressID": {req.AddressID}}, nil
	})
}

// IdentitytestEmailAddressList sends one bodyless GET /v1/email/address-list
// with only the optional native limit/cursor and original isolated ordinary
// cookie. It never follows pagination or infers cursor scope. It shares
// IdentitytestEmailAddressGet's unread-response ownership, bounded IO, cleanup,
// no-redirect/no-helper-retry and secret-safe error semantics.
func IdentitytestEmailAddressList(owner testing.TB, ctx context.Context, req EmailAddressListRequest) (*http.Response, error) {
	return sendEmailAddressRead(owner, ctx, req.Client, req.Origin, req.Session, "/v1/email/address-list", func() (url.Values, error) {
		// Match http/email.decodeAddressQuery's wire bounds. Cursor syntax and
		// scope belong to the native email owner, not this transport consumer.
		if req.Limit > 100 || len(req.Cursor) > 512 {
			return nil, identity.InvalidInputError{Field: "email_address_list"}
		}
		query := make(url.Values)
		if req.Limit != 0 {
			query.Set("limit", strconv.FormatUint(uint64(req.Limit), 10))
		}
		if req.Cursor != "" {
			query.Set("cursor", req.Cursor)
		}
		return query, nil
	})
}

func sendEmailAddressRead(owner testing.TB, ctx context.Context, original *http.Client, origin string, fixture *SessionFixture, path string, parameters func() (url.Values, error)) (*http.Response, error) {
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
	query, err := parameters()
	if err != nil {
		return nil, err
	}
	endpoint, transport, err := validateVerifiedLoopbackClient(original, origin)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "email_address_read"}
	}
	jar, err := emailAddressReadCookieJar(owner, ctx, endpoint, fixture)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, original, transport)
	client.Jar = nil
	if jar.state != nil {
		client.Jar = passwordVerificationJar{original: jar}
	}
	handedOff := false
	defer func() {
		if !handedOff {
			cancel()
			client.Transport.(*http.Transport).CloseIdleConnections()
			if jar.state != nil {
				jar.state.close()
			}
		}
	}()
	endpoint.Path, endpoint.RawQuery = path, query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return nil, identity.InvalidInputError{Field: "email_address_read"}
	}
	request.Header.Set("Origin", origin)
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	if err := ctx.Err(); err != nil {
		_ = response.Body.Close()
		return nil, err
	}
	if jar.state != nil && len(jar.Cookies(endpoint)) != 1 {
		_ = response.Body.Close()
		return nil, identity.ConflictError{}
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	handedOff = true
	return response, nil
}

func emailAddressReadCookieJar(owner testing.TB, ctx context.Context, endpoint *url.URL, fixture *SessionFixture) (CookieJar, error) {
	if fixture == nil {
		return CookieJar{}, nil
	}
	cookies, err := IdentitytestCookies(ctx, IdentitytestCookiesRequest{Session: *fixture})
	if err != nil {
		return CookieJar{}, err
	}
	jar := cookies.Jar
	if !sameCookieOrigin(endpoint, jar.state.origin) {
		jar.state.close()
		return CookieJar{}, identity.InvalidInputError{Field: "email_address_read"}
	}
	owner.Cleanup(jar.state.close)
	return jar, nil
}
