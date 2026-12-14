package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// OAuthFirstPasswordRequest selects the native original OAuth-cookie
// first-password Set operation, not the Email OTP bearer profile. Client and
// Origin use PasswordLoginRequest's verified canonical loopback TLS and
// isolated *cookiejar.Jar requirements, with HTTP/1 only and no HTTP/2 opt-ins.
// The jar must already hold the original OAuth session cookie. CSRF is that
// browser's current original synchronizer, not a generated or renewed value.
// Do not mutate client configuration or share the jar with a concurrent dialog.
//
// ProofID is the original already-issued opaque reauthentication handle, not a
// signed proof or a command ID. Only the native HTTP envelope (22..128 visible
// ASCII bytes) is checked locally. NewPassword must be nonempty UTF-8; both
// strings and the original 1..256 HTTP-token-byte RequestKey are sent without
// normalization. The closed JSON must fit the Reference 16 KiB body budget.
// Syntax and cookie possession grant no authority: native original-session,
// proof, origin/CSRF, freshness, one-use and password-policy checks stay owned
// by the server. Keep identical inputs, browser and key after uncertain IO;
// an error neither proves rollback nor permits a replacement operation.
type OAuthFirstPasswordRequest struct {
	Client      *http.Client
	Origin      string
	CSRF        string
	ProofID     string
	NewPassword string
	RequestKey  string
}

// Format withholds original browser, synchronizer, proof, password and key.
func (OAuthFirstPasswordRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthFirstPasswordRequest([REDACTED])")
}

// MarshalJSON denies incidental credential and fixture-data export.
func (OAuthFirstPasswordRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_first_password_serialization"}
}

// MarshalText denies incidental textual export of original credential custody.
func (OAuthFirstPasswordRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_first_password_serialization"}
}

// IdentitytestOAuthFirstPassword sends one keyed POST /v1/password/set with
// exactly proofID and newPassword in JSON, the original jar's cookies, exact
// Origin and current X-CSRF-Token. It is unavailable outside tests. It never
// creates or refreshes proof/session authority, starts reauthentication, calls
// a provider, uses bearer or OTP input, follows redirects, automatically retries
// or permits net/http to replay an uncertain sent body. Only an explicit caller
// repeat submits the identical original keyed operation again.
//
// The original native response is returned unread and untouched, including
// denials, redirects, replay metadata and uncertain outcomes. Nil error means
// HTTP completed, not that password creation committed. Never log or serialize
// the response: its Request retains browser, proof, password and keyed intent.
// The caller owns prompt body closure and its fixture resources. Test cleanup
// closes the body, cancels remaining IO and closes only cloned idle connections,
// not the caller's client/jar or server session. Response cookies remain visible
// but are never adopted into the original jar. Earlier context/client deadlines
// win over the shared eight-second bound, including response reads. Errors
// contain fixed text or original context errors, never transport diagnostics,
// URLs, credentials or response contents.
func IdentitytestOAuthFirstPassword(owner testing.TB, ctx context.Context, req OAuthFirstPasswordRequest) (*http.Response, error) {
	response, err := sendOAuthSessionAccess(owner, ctx, req.Client, req.Origin, req.CSRF, req.RequestKey,
		"/v1/password/set", func() ([]byte, error) { return oauthFirstPasswordBody(req) })
	if invalid, ok := errors.AsType[identity.InvalidInputError](err); ok && invalid.Field == "oauth_session_access" {
		return nil, identity.InvalidInputError{Field: "oauth_first_password"}
	}
	return response, err
}

func oauthFirstPasswordBody(req OAuthFirstPasswordRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "oauth_first_password"}
	// http/password.NewOAuthFirstPasswordHandler accepts an opaque visible
	// handle, not the canonical CommandID profile used by the Email OTP lane.
	if len(req.ProofID) < 22 || len(req.ProofID) > 128 {
		return nil, invalid
	}
	for i := range len(req.ProofID) {
		if req.ProofID[i] < 0x21 || req.ProofID[i] > 0x7e {
			return nil, invalid
		}
	}
	if len(req.NewPassword) == 0 || len(req.NewPassword) > maximumPasswordLoginBytes || !utf8.ValidString(req.NewPassword) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		ProofID     string `json:"proofID"`
		NewPassword string `json:"newPassword"`
	}{req.ProofID, req.NewPassword})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		clear(body)
		return nil, invalid
	}
	return body, nil
}
