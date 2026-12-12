package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// MFAListRequest selects one native self MFA inventory read. Client and Origin
// use PasswordLoginRequest's canonical verified loopback TLS profile. Session
// is an adopted original ordinary cookie; nil explicitly selects an anonymous
// native result. The caller's Client.Jar is never used. Inputs and client
// configuration must not be mutated concurrently.
type MFAListRequest struct {
	Client  *http.Client
	Origin  string
	Session *SessionFixture
}

// Format withholds borrowed session custody and client configuration.
func (MFAListRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.MFAListRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed session and client data.
func (MFAListRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_list_serialization"}
}

// MarshalText denies implicit textual export of borrowed session custody.
func (MFAListRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "mfa_list_serialization"}
}

// IdentitytestMFAList sends one bodyless, queryless GET /v1/mfa/list with the
// original isolated ordinary cookie. It is unavailable outside tests. It adds
// no alternate credential, proof, administrative selector or policy authority; the native
// server owns authorization and the returned inventory. It follows no redirect
// and makes no helper retry. Nil error means HTTP completed, not an authorized
// read. Response cookies are observable but never adopted.
//
// The original response, including status and denials, is returned unread and
// untouched. The caller must interpret native results and promptly close the
// body. Never log or serialize the response: its Request retains the cookie.
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, purges owned
// cookie copies, cancels remaining IO and closes only cloned idle connections;
// it does not modify the caller's client/jar or sign out the server session.
// Errors omit transport details, URLs, credentials and response bodies.
func IdentitytestMFAList(owner testing.TB, ctx context.Context, req MFAListRequest) (*http.Response, error) {
	return sendEmailAddressRead(owner, ctx, req.Client, req.Origin, req.Session, "/v1/mfa/list", func() (url.Values, error) {
		return nil, nil
	})
}
