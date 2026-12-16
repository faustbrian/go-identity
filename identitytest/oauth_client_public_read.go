package identitytest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// OAuthClientPublicReadRequest selects the existing native authenticated public
// metadata read. Client and Origin use PasswordLoginRequest's canonical verified
// loopback TLS profile. Session is the adopted original ordinary cookie; nil
// explicitly selects an anonymous negative exercise, never the caller's jar.
// ClientID is the exact canonical managed client ID returned by native
// registration. Current session admission, issuer tenant and registered-client
// status remain server-owned; this request grants no management authority.
// Inputs and client configuration must not be mutated during the call/response.
type OAuthClientPublicReadRequest struct {
	Client   *http.Client
	Origin   string
	Session  *SessionFixture
	ClientID string
}

// Format withholds session custody, client selection and client configuration.
func (OAuthClientPublicReadRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthClientPublicReadRequest([REDACTED])")
}

// MarshalJSON refuses implicit export of borrowed session and selection data.
func (OAuthClientPublicReadRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_client_public_read_serialization"}
}

// MarshalText refuses implicit textual export of borrowed custody.
func (OAuthClientPublicReadRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_client_public_read_serialization"}
}

// IdentitytestOAuthClientPublicRead sends one bodyless GET
// /v1/oauth-server/client-get-public with only the exact clientID query,
// same-origin header and original ordinary cookie. It is unavailable outside
// tests. It creates no authority, sends no bearer or management grant, follows
// no redirects, retries no request and never adopts response cookies.
//
// The original verified response is returned unread and untranslated, including
// native denials and redirects. A nil error means HTTP completed, not an
// authorized read. Interpret the native response and promptly close its body;
// never log or serialize it, because its Request retains the original cookie.
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes bodies and helper-owned cookie
// copies, cancels IO and closes only cloned idle connections, without changing
// caller configuration or revoking the native session. Errors omit credentials,
// selectors, URLs, response bodies and transport diagnostics.
func IdentitytestOAuthClientPublicRead(owner testing.TB, ctx context.Context, req OAuthClientPublicReadRequest) (*http.Response, error) {
	return sendEmailAddressRead(owner, ctx, req.Client, req.Origin, req.Session, "/v1/oauth-server/client-get-public", func() (url.Values, error) {
		// Match http/oauthserver/client_public_read.go's selected native
		// managed-ID grammar without adding an OAuth dependency or authority.
		const managedPrefix = "managed."
		if !strings.HasPrefix(req.ClientID, managedPrefix) {
			return nil, identity.InvalidInputError{Field: "oauth_client_public_read"}
		}
		if _, err := identity.ParseSubjectID(strings.TrimPrefix(req.ClientID, managedPrefix)); err != nil {
			return nil, identity.InvalidInputError{Field: "oauth_client_public_read"}
		}
		return url.Values{"clientID": {req.ClientID}}, nil
	})
}
