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

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// OAuthSessionAccessPrepareRequest selects native private session-access proof
// preparation, not a standard OAuth grant. Client and Origin use the verified
// canonical loopback TLS and original isolated *cookiejar.Jar requirements of
// PasswordLoginRequest. The jar must already hold the original ordinary native
// session. CSRF is its original canonical synchronizer, not a generated value.
// RequestKey is the exact original native idempotency key (1..256 HTTP-token
// bytes); preserve it and the original browser after an uncertain result.
// Neither request syntax nor cookie possession establishes native authority.
// Do not mutate client configuration or share the jar with a concurrent dialog.
type OAuthSessionAccessPrepareRequest struct {
	Client     *http.Client
	Origin     string
	CSRF       string
	RequestKey string
}

// Format withholds original browser, synchronizer and request-key custody.
func (OAuthSessionAccessPrepareRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthSessionAccessPrepareRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (OAuthSessionAccessPrepareRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_session_access_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (OAuthSessionAccessPrepareRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_session_access_serialization"}
}

// OAuthSessionAccessExchangeRequest borrows an original delivered preparation
// tuple for one caller-selected native exchange. Client, Origin, CSRF and
// RequestKey have OAuthSessionAccessPrepareRequest's browser-custody contract.
// Proof is the original opaque capability text, without normalization; only its
// canonical character profile and 16 KiB native ceiling are checked locally.
// ProofCommandID and GrantID are the exact canonical native command/subject IDs
// returned by that preparation. The entire closed JSON request must also fit
// the selected Reference baseline's 16 KiB request-body ceiling.
//
// This helper does not parse or verify the capability, discover a preparation,
// create credentials or establish authority. The native owner alone checks
// syntax, original bindings, current browser/CSRF/consent and one-use authority.
// Keep the identical tuple, key and browser for any explicit original repeat;
// uncertain IO does not establish rollback or permit replacement issuance.
type OAuthSessionAccessExchangeRequest struct {
	Client         *http.Client
	Origin         string
	CSRF           string
	RequestKey     string
	Proof          string
	ProofCommandID string
	GrantID        string
}

// Format withholds original browser, synchronizer, proof and keyed intent.
func (OAuthSessionAccessExchangeRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.OAuthSessionAccessExchangeRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (OAuthSessionAccessExchangeRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_session_access_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (OAuthSessionAccessExchangeRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "oauth_session_access_serialization"}
}

// IdentitytestOAuthSessionAccessPrepare sends one keyed JSON {} POST to
// /v1/oauth-server/session-token-prepare with the original jar's cookies,
// exact Origin and original X-CSRF-Token. It is unavailable outside tests.
// It neither establishes consent nor generates authority, follows redirects,
// retries, changes browser custody or parses the response. The caller must
// interpret native completion and retain any bounded original proof tuple
// before explicitly choosing IdentitytestOAuthSessionAccessExchange.
//
// The original response is returned unread and untouched, including denials,
// redirects and uncertain native completion. Nil error means HTTP completed,
// not that preparation committed or a proof is available. Native replay exposes
// completion alone; it never grants permission to invent a new request key.
// Never log or serialize the response: its Request retains browser/key custody
// and its body may contain the only proof disclosure. The caller owns prompt
// body closure and its fixture resources. Test cleanup closes the body, cancels
// remaining IO and closes only cloned idle connections. Response cookies remain
// observable but are never adopted into the original jar.
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Errors contain fixed text or original context
// errors, never transport diagnostics, URLs, credentials or response contents.
func IdentitytestOAuthSessionAccessPrepare(owner testing.TB, ctx context.Context, req OAuthSessionAccessPrepareRequest) (*http.Response, error) {
	return sendOAuthSessionAccess(owner, ctx, req.Client, req.Origin, req.CSRF, req.RequestKey,
		"/v1/oauth-server/session-token-prepare", func() ([]byte, error) { return []byte("{}"), nil })
}

// IdentitytestOAuthSessionAccessExchange sends one keyed POST to
// /v1/oauth-server/session-token with only proof, proof_command_id and grant_id
// in closed JSON, the original jar's cookies, exact Origin and X-CSRF-Token.
// It is unavailable outside tests and never prepares a proof, uses a standard
// OAuth grant, selects client/scope/resource, follows redirects, automatically
// retries or permits net/http to replay an uncertain sent body.
//
// Its native response is returned unread and untouched, under Prepare's
// response ownership, privacy, cleanup and deadline contract. Nil error means
// HTTP completed, not that access issuance committed. Never log or serialize
// it: the response may contain the only access token and its Request retains
// original browser, proof and keyed intent. Explicit original repeats preserve
// the exact tuple; native completion alone does not disclose another token.
func IdentitytestOAuthSessionAccessExchange(owner testing.TB, ctx context.Context, req OAuthSessionAccessExchangeRequest) (*http.Response, error) {
	return sendOAuthSessionAccess(owner, ctx, req.Client, req.Origin, req.CSRF, req.RequestKey,
		"/v1/oauth-server/session-token", func() ([]byte, error) { return oauthSessionAccessExchangeBody(req) })
}

func oauthSessionAccessExchangeBody(req OAuthSessionAccessExchangeRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "oauth_session_access"}
	if _, err := identity.ParseCommandID(req.ProofCommandID); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseSubjectID(req.GrantID); err != nil {
		return nil, invalid
	}
	// http/oauthserver/base/session_token_wire.go bounds opaque proof custody
	// to 16 KiB and excludes alternate whitespace/padded text before parsing.
	if len(req.Proof) == 0 || len(req.Proof) > 16<<10 {
		return nil, invalid
	}
	for i := range len(req.Proof) {
		c := req.Proof[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return nil, invalid
		}
	}
	body, err := json.Marshal(struct {
		Proof          string `json:"proof"`
		ProofCommandID string `json:"proof_command_id"`
		GrantID        string `json:"grant_id"`
	}{req.Proof, req.ProofCommandID, req.GrantID})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		clear(body)
		return nil, invalid
	}
	return body, nil
}

func sendOAuthSessionAccess(owner testing.TB, ctx context.Context, source *http.Client, originText, csrf, requestKey, path string, encode func() ([]byte, error)) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "oauth_session_access"}
	if _, err := session.ParseCSRFToken(csrf); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(requestKey)); err != nil {
		return nil, invalid
	}
	origin, transport, err := validateLoginClient(source, originText)
	if err != nil {
		return nil, invalid
	}
	// Go 1.27 Transport.Clone initializes an opted-in HTTP/2 source transport.
	// Reject before cloning to preserve the borrowed browser configuration.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	body, err := encode()
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, source, transport)
	// Native private session endpoints never update browser custody. Reuse the
	// existing read-only jar view so unexpected Set-Cookie stays response-only.
	client.Jar = passwordVerificationJar{original: source.Jar}
	owned := client.Transport.(*http.Transport)
	owned.Protocols = new(http.Protocols)
	owned.Protocols.SetHTTP1(true)
	owned.ForceAttemptHTTP2 = false
	owned.TLSNextProto = nil
	owned.TLSClientConfig.NextProtos = []string{"http/1.1"}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+path, bytes.NewReader(body))
	if err != nil {
		clear(body)
		cancel()
		return nil, invalid
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Idempotency-Key", requestKey)
	// net/http otherwise treats Idempotency-Key plus GetBody as replay consent.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		err = passwordLoginError(ctx)
		clear(body)
		cancel()
		return nil, err
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
