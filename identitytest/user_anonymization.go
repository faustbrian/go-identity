package identitytest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"testing"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// UserAnonymizationRequest selects the existing administrative anonymization
// admission or original-key replay. Client and Origin meet PasswordLoginRequest's
// verified loopback TLS and isolated jar requirements. The jar already holds the
// real disposable administrator's session and signed device cookies, and
// Synchronizer is that dialog's original CSRF token. The helper establishes no
// authority and does not issue, replace or verify credentials separately.
//
// UserID, Reason, Synchronizer and RequestKey are sent unchanged. Password is
// supplied for first admission; nil intentionally omits it for original-key
// replay, whereas a supplied empty password is invalid. Retain the original key
// and intent after uncertain results. Inputs, client configuration and the jar
// must not be mutated or shared with a concurrent dialog during this call.
type UserAnonymizationRequest struct {
	Client       *http.Client
	Origin       string
	UserID       string
	Reason       string
	Password     *string
	Synchronizer string
	RequestKey   string
}

// Format prevents diagnostics from traversing private intent or browser custody.
func (UserAnonymizationRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.UserAnonymizationRequest([REDACTED])")
}

// MarshalJSON denies implicit export of private anonymization inputs.
func (UserAnonymizationRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("identitytest: user anonymization serialization denied")
}

// MarshalText denies implicit textual export of private anonymization inputs.
func (UserAnonymizationRequest) MarshalText() ([]byte, error) {
	return nil, errors.New("identitytest: user anonymization serialization denied")
}

// IdentitytestUserAnonymization sends exactly one POST /v1/user/anonymize with
// the original request cookies, synchronizer, key and native JSON intent. It is
// unavailable outside tests. It performs no login, credential issuance, direct
// storage access, redirect, retry or transport body replay. Response Set-Cookie
// headers remain visible but cannot change the caller's jar.
//
// The final response is returned unread and unchanged, including denials,
// conflicts and redirects. A nil error means only transport completion, not
// committed admission, completed anonymization or actual deletion. The caller
// must assert the native pending receipt and any later owner completion itself.
// The returned Request can retain private inputs and must not be logged.
//
// Earlier context/client deadlines win over the shared eight-second maximum,
// including final response reads. The caller owns prompt body closure and all
// server resources. Test cleanup also closes the body, cancels remaining IO and
// closes only the cloned transport's idle connections. Errors retain no private
// input, URL, response body or transport detail.
func IdentitytestUserAnonymization(owner testing.TB, ctx context.Context, req UserAnonymizationRequest) (*http.Response, error) {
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
	if req.Password != nil {
		password := *req.Password
		req.Password = &password
	}
	invalid := identity.InvalidInputError{Field: "user_anonymization"}
	// Match http/session's adminStatusID and adminStatusReason rather than
	// imposing canonical-ID or free-text reason rules on existing native intent.
	user := identity.User{ID: identity.UserID(req.UserID), TenantID: "structural", Status: identity.StatusActive, Version: 1}
	if user.Validate("structural") != nil || len(req.Reason) < 1 || len(req.Reason) > 512 || !utf8.ValidString(req.Reason) {
		return nil, invalid
	}
	for _, r := range req.Reason {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return nil, invalid
		}
	}
	if req.Password != nil && (len(*req.Password) < 1 || len(*req.Password) > 1<<20 || !utf8.ValidString(*req.Password)) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.Synchronizer); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateLoginClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		UserID   string  `json:"userID"`
		Reason   string  `json:"reason"`
		Password *string `json:"password,omitempty"`
	}{UserID: req.UserID, Reason: req.Reason, Password: req.Password})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	// The native route never changes browser custody. Borrow request cookies
	// without allowing http.Client to apply response cookies before returning.
	client.Jar = passwordVerificationJar{original: req.Client.Jar}
	response, err := passwordChangePost(ctx, client, origin, "/v1/user/anonymize", body, req.Synchronizer, req.RequestKey)
	if err != nil {
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
