package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// PasskeyListRequest selects one native self passkey-inventory page. Client and
// Origin use PasswordLoginRequest's canonical verified loopback TLS profile.
// Session is an adopted original ordinary cookie; nil explicitly selects an
// anonymous denial probe. The caller's Client.Jar is never used. Limit zero
// omits the optional query and preserves the native default (100); otherwise it
// is 1..100. Empty After omits the exclusive keyset continuation; nonempty After
// uses identity.ParseIdentifierID's exact grammar without normalization. It is
// a native safe reference ID, not an RP credential ID or authority. Server
// policy authorizes every page. Inputs must not be mutated concurrently.
type PasskeyListRequest struct {
	Client  *http.Client
	Origin  string
	Session *SessionFixture
	Limit   uint32
	After   string
}

// Format withholds session custody, page selection and client configuration.
func (PasskeyListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PasskeyListRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed session and selection data.
func (PasskeyListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_list_serialization"}
}

// MarshalText denies implicit textual export of borrowed session custody.
func (PasskeyListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "passkey_list_serialization"}
}

// IdentitytestPasskeyList sends one bodyless GET /v1/passkey/list with only the
// optional native after/limit and original isolated ordinary cookie. It is
// unavailable outside tests. It creates no authority, sends no administrative
// selector, bearer, key or CSRF proof, and never follows pagination, redirects
// or helper retries. Nil error means HTTP completed, not an authorized read.
//
// The original response is returned unread and untouched, including denials
// and redirects. The caller must interpret native results and promptly close
// the body. Never log or serialize the response: its Request retains the cookie
// and page selection. Response cookies are observable but never adopted.
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, purges owned
// cookie copies, cancels remaining IO and closes only cloned idle connections.
// It does not modify the caller's client/jar or sign out the server session.
// Errors omit transport details, URLs, credentials, selection and response data.
func IdentitytestPasskeyList(owner testing.TB, ctx context.Context, req PasskeyListRequest) (*http.Response, error) {
	return sendEmailAddressRead(owner, ctx, req.Client, req.Origin, req.Session, "/v1/passkey/list", func() (url.Values, error) {
		// Match http/passkey.NewListHandler's native query contract; an after
		// reference is an IdentifierID, not an opaque email-address cursor.
		if req.Limit > 100 {
			return nil, identity.InvalidInputError{Field: "passkey_list"}
		}
		query := make(url.Values)
		if req.After != "" {
			if _, err := identity.ParseIdentifierID(req.After); err != nil {
				return nil, identity.InvalidInputError{Field: "passkey_list"}
			}
			query.Set("after", req.After)
		}
		if req.Limit != 0 {
			query.Set("limit", strconv.FormatUint(uint64(req.Limit), 10))
		}
		return query, nil
	})
}
