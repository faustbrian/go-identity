package identitytest

import (
	"bytes"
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

// UsernameRenameRequest selects one original cookie/password-proof self rename.
// Client and Origin use PasswordLoginRequest's physical verified loopback TLS
// profile, restricted to HTTP/1 without HTTP/2 opt-ins. ReferenceOrigin is
// either that same Origin or the fixture's exact
// configured HTTPS DNS origin, used only for HTTP Host and Origin when different.
// Session is the original adopted ordinary
// session for the physical Origin; Client.Jar is neither consulted nor updated.
// CSRF is that session's original native synchronizer. ProofID identifies the
// genuine committed password verification bound to identity.username.update;
// its shape does not establish proof authority. No proof is created or renewed.
//
// IdentifierID and both positive, incrementable versions are the caller's exact
// original native directory selection, never a newer read. Username preserves
// 1..128 UTF-8 bytes without trimming, case folding or normalization. RequestKey
// is the caller's original 1..256-byte native HTTP token key. Keep every input,
// the original cookie and the same key after uncertain IO or a committed rename
// invalidates the session: only an explicit caller repeat requests native
// original-result recovery. The server alone owns authentication, proof use,
// username policy, authorization, cooldown and session invalidation. Do not
// mutate inputs, the fixture or client configuration during a call.
type UsernameRenameRequest struct {
	Client                      *http.Client
	Origin                      string
	ReferenceOrigin             string
	Session                     SessionFixture
	CSRF                        string
	RequestKey                  string
	ProofID                     string
	IdentifierID                string
	ExpectedIdentifierVersion   uint64
	ExpectedVerificationVersion uint64
	Username                    string
}

// Format withholds original cookie, proof, synchronizer, key and rename intent.
func (UsernameRenameRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.UsernameRenameRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (UsernameRenameRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "username_rename_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (UsernameRenameRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "username_rename_serialization"}
}

// IdentitytestUsernameRename sends exactly one POST /v1/username/update with
// only proofID, identifierID, expectedIdentifierVersion,
// expectedVerificationVersion and username. It is unavailable outside tests.
// It sends the original adopted cookie, exact Origin, original CSRF and native
// key without bearer/device credentials, proof creation, redirects or automatic
// retry. The sent body is non-replayable despite the Idempotency-Key header.
//
// The original response is returned unread and untouched, including denials,
// redirects and uncertain or historical outcomes. Nil error means HTTP
// completed, not that rename committed or current session authority survives.
// Interpret the native result and promptly close its body. Never log or
// serialize the response: its Request retains cookie, proof, CSRF, key and
// rename intent. Response cookies and synchronizers are never adopted.
//
// Earlier context/client deadlines win over the eight-second bound, including
// response reads. Test cleanup closes the body, cancels remaining IO and closes
// only cloned idle connections, not the original client/jar or server records.
// Errors disclose fixed text or original context errors, never credentials,
// URLs, response data or transport details. Failure does not establish rollback.
func IdentitytestUsernameRename(owner testing.TB, ctx context.Context, req UsernameRenameRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "username_rename"}
	body, err := usernameRenameBody(req)
	if err != nil {
		return nil, err
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	route, transport, err := newUsernameRenameRoute(req.Client, req.Origin, req.ReferenceOrigin)
	if err != nil {
		return nil, invalid
	}
	// Transport.Clone can initialize HTTP/2 on its source before returning.
	// As in scim_user_get.go, reject opt-ins first so the caller's original
	// transport remains valid and unchanged for an exact original-key retry.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, &route.endpoint)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	client.Jar = nil
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	response, err := sendUsernameRename(owner, ctx, client, route, req, cookie, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func newUsernameRenameRoute(client *http.Client, origin, referenceOrigin string) (passkeyReferenceRoute, *http.Transport, error) {
	if referenceOrigin != origin {
		return newPasskeyReferenceRoute(client, origin, referenceOrigin)
	}
	physical, transport, err := validateVerifiedLoopbackClient(client, origin)
	if err != nil {
		return passkeyReferenceRoute{}, nil, err
	}
	// Unlike WebAuthn, native username mutation does not require a DNS relying
	// party. Its configured Origin may be the exact verified loopback listener.
	return passkeyReferenceRoute{endpoint: *physical, origin: origin, authority: physical.Host}, transport, nil
}

func usernameRenameBody(req UsernameRenameRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "username_rename"}
	// Match http/password's usernameRenameInput and username.RenameRequest's
	// original-shape validation, not the native username normalization policy.
	if len(req.ProofID) < 22 || len(req.ProofID) > 128 {
		return nil, invalid
	}
	for i := range len(req.ProofID) {
		if req.ProofID[i] < 33 || req.ProofID[i] > 126 {
			return nil, invalid
		}
	}
	if _, err := identity.ParseIdentifierID(req.IdentifierID); err != nil {
		return nil, invalid
	}
	if req.ExpectedIdentifierVersion == 0 || req.ExpectedIdentifierVersion == ^uint64(0) || req.ExpectedVerificationVersion == 0 || req.ExpectedVerificationVersion == ^uint64(0) || len(req.Username) == 0 || len(req.Username) > 128 || !utf8.ValidString(req.Username) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		ProofID                     string `json:"proofID"`
		IdentifierID                string `json:"identifierID"`
		ExpectedIdentifierVersion   uint64 `json:"expectedIdentifierVersion"`
		ExpectedVerificationVersion uint64 `json:"expectedVerificationVersion"`
		Username                    string `json:"username"`
	}{req.ProofID, req.IdentifierID, req.ExpectedIdentifierVersion, req.ExpectedVerificationVersion, req.Username})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return body, nil
}

func sendUsernameRename(owner testing.TB, ctx context.Context, client *http.Client, route passkeyReferenceRoute, input UsernameRenameRequest, cookie http.Cookie, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+"/v1/username/update", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "username_rename"}
	}
	if route.origin == route.endpoint.String() {
		request.Header.Set("Origin", route.origin)
	} else if route.apply(request) != nil {
		return nil, identity.InvalidInputError{Field: "username_rename"}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", input.CSRF)
	request.Header.Set("Idempotency-Key", input.RequestKey)
	request.AddCookie(&cookie)
	// Native original-key recovery, not net/http's connection retry machinery,
	// owns any intentional repeat after the original request may have committed.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
