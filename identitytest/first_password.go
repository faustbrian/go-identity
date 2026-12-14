package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// FirstPasswordRequest selects the native original Email OTP bearer-only
// first-password operation. Client and Origin use PasswordLoginRequest's
// canonical verified loopback TLS profile, with HTTP/1 only and no HTTP/2
// opt-ins. No cookie jar is required or accessed. Client configuration must
// not be mutated concurrently while the helper or response is in use.
//
// Bearer is the original already-issued native Email OTP session token without
// its prefix. SendCommandID is the canonical command of the already-committed
// first-password step-up Send; Code is its original delivered 4..128-byte
// visible-ASCII value. NewPassword is nonempty UTF-8. Their exact bytes and the
// original 1..256-byte native RequestKey are preserved without normalization.
// The closed encoded JSON must fit the Reference baseline's 16 KiB body budget.
// Syntax checks grant no authority: native source authentication, HIBP/password
// policy, original OTP consumption and atomic version-one creation remain
// server-owned. Preserve original inputs and key after uncertain IO; an error
// neither establishes rollback nor permits a replacement logical operation.
type FirstPasswordRequest struct {
	Client        *http.Client
	Origin        string
	Bearer        string
	SendCommandID string
	Code          string
	NewPassword   string
	RequestKey    string
}

// Format withholds original bearer, OTP, password and keyed intent.
func (FirstPasswordRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.FirstPasswordRequest([REDACTED])")
}

// MarshalJSON denies incidental credential and fixture-data export.
func (FirstPasswordRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "first_password_serialization"}
}

// MarshalText denies incidental textual export of original credential custody.
func (FirstPasswordRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "first_password_serialization"}
}

// IdentitytestFirstPassword sends one keyed POST /v1/password/set with exactly
// sendCommandID, code and newPassword in JSON and the original bearer as its
// sole authority. It is unavailable outside tests. It never issues a Send,
// creates proof/session authority, uses cookies or CSRF, follows redirects,
// automatically retries or makes a sent body replayable. Only an explicit
// caller repeat submits the identical original keyed operation again.
//
// The original native response is returned unread and untouched, including
// denials, redirects, replay metadata and uncertain outcomes. Nil error means
// only HTTP completion, not that password creation committed. The caller must
// interpret native results and promptly close the response body. Never log or
// serialize the response: its Request retains bearer, OTP, password and key.
// Test cleanup closes the body, cancels remaining IO and closes only cloned
// idle connections, not the original client/jar or server session. Earlier
// context/client deadlines win over the shared eight-second bound, including
// response reads. Errors contain only fixed text or original context errors,
// never transport diagnostics, URLs, credentials or response contents.
func IdentitytestFirstPassword(owner testing.TB, ctx context.Context, req FirstPasswordRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "first_password"}
	if _, err := session.ParseToken(req.Bearer); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(req.SendCommandID); err != nil {
		return nil, invalid
	}
	// http/password.NewFirstPasswordHandler uses NewOneTimeCode's native
	// 4..128 visible-ASCII envelope, not a six-digit-only client policy.
	if len(req.Code) < 4 || len(req.Code) > 128 {
		return nil, invalid
	}
	for i := range len(req.Code) {
		if req.Code[i] < 0x21 || req.Code[i] > 0x7e {
			return nil, invalid
		}
	}
	if len(req.NewPassword) == 0 || len(req.NewPassword) > maximumPasswordLoginBytes || !utf8.ValidString(req.NewPassword) {
		return nil, invalid
	}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	// Go 1.27 Transport.Clone initializes an opted-in HTTP/2 source transport.
	// Refuse before cloning so an explicit original repeat borrows unchanged
	// caller-owned configuration, as with the other strict HTTP/1 drivers.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		SendCommandID string `json:"sendCommandID"`
		Code          string `json:"code"`
		NewPassword   string `json:"newPassword"`
	}{req.SendCommandID, req.Code, req.NewPassword})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return sendKeyedBearerPOST(owner, ctx, req.Client, origin, transport, req.Bearer, req.RequestKey, "/v1/password/set", body)
}
