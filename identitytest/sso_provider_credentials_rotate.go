package identitytest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// SSOProviderCredentialsRotateRequest selects the existing opt-in disabled
// static OIDC provider's encrypted-reference rotation. Client and Origin use
// PasswordLoginRequest's physical verified-loopback HTTPS profile, restricted
// to HTTP/1. ReferenceOrigin is the same Origin or the fixture's exact configured
// HTTPS DNS origin, used only for HTTP Host and Origin. Session is the original
// adopted ordinary cookie for the physical Origin; Client.Jar is never used.
//
// CredentialEnvelope borrows already-issued encrypted envelope bytes (1..32768),
// not plaintext or a sealing request. Generation and both canonical UTC whole-
// microsecond timestamps are the original encrypted reference binding. Neither
// timestamp is renewed or checked against the current clock: native original-
// command recovery can retain an expired reference. ProviderID is 1..128 visible
// ASCII bytes and ExpectedVersion is positive and incrementable. The wire fixes
// no overlap; protocol, purpose, audience, organization and envelope key remain
// server-selected. Validation establishes structure, never reference authority.
//
// Preserve every original input, including Session, CSRF, RequestKey, envelope
// and timestamps, for an explicit retry. Do not rebuild intent from newer reads
// or mutate the borrowed inputs/client configuration during a call. Native
// authentication, current authorization, reference authentication, lifetime,
// versions and original-key reconciliation remain authoritative.
type SSOProviderCredentialsRotateRequest struct {
	Client             *http.Client
	Origin             string
	ReferenceOrigin    string
	Session            SessionFixture
	CSRF               string
	RequestKey         string
	ProviderID         string
	ExpectedVersion    uint64
	CredentialEnvelope []byte
	Generation         uint64
	IssuedAt           time.Time
	ExpiresAt          time.Time
}

// Format withholds session custody, private encrypted input and original intent.
func (SSOProviderCredentialsRotateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.SSOProviderCredentialsRotateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (SSOProviderCredentialsRotateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sso_provider_credentials_rotate_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials and intent.
func (SSOProviderCredentialsRotateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "sso_provider_credentials_rotate_serialization"}
}

// IdentitytestSSOProviderCredentialsRotate sends one non-replayable keyed POST
// /v1/sso/provider/credentials-rotate with the original cookie, CSRF, reference
// and fixed no-overlap policy. It is unavailable outside tests. It creates no
// credentials or authority, performs no provider exchange, retries no request,
// follows no redirect and adopts no response cookies or synchronizers.
//
// The original response is returned unread and untranslated, including denial,
// conflict, unresolved and historical results. Nil error means HTTP completed,
// not that rotation committed, credentials are usable or the provider is enabled.
// Interpret the native result and promptly close the body. Never log or serialize
// the response: its Request retains cookie, CSRF, key and encrypted input.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the body, cancels remaining IO
// and closes only cloned idle connections, not caller client/jar or server state.
// Errors disclose fixed text or original context errors, never transport details,
// URLs, credentials, encrypted input or response data. Failure proves no rollback.
func IdentitytestSSOProviderCredentialsRotate(owner testing.TB, ctx context.Context, req SSOProviderCredentialsRotateRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "sso_provider_credentials_rotate"}
	body, err := ssoProviderCredentialsRotateBody(req)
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
	// Like the strict HTTP/1 consumers, reject opt-ins before Clone can
	// initialize caller-owned HTTP/2 state. Only the caller chooses a repeat.
	protocols := transport.Protocols
	if transport.ForceAttemptHTTP2 || protocols != nil && (!protocols.HTTP1() || protocols.HTTP2() || protocols.UnencryptedHTTP2()) {
		return nil, invalid
	}
	cookie, err := originalRefreshCookie(req.Session, &route.endpoint)
	if err != nil {
		return nil, err
	}
	if !isOriginalAuditReadCookie(cookie.Name) || cookie.Name == "__Host-identity_device" {
		return nil, invalid
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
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
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, route.endpoint.String()+"/v1/sso/provider/credentials-rotate", bytes.NewReader(body))
	if err != nil || route.apply(request) != nil {
		return nil, invalid
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", req.CSRF)
	request.Header.Set("Idempotency-Key", req.RequestKey)
	request.AddCookie(&cookie)
	// The native key coordinates original-result recovery; it does not permit
	// net/http to replay this sent POST after an uncertain network outcome.
	request.GetBody = nil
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

func ssoProviderCredentialsRotateBody(req SSOProviderCredentialsRotateRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "sso_provider_credentials_rotate"}
	// Match http/sso/provider_credentials_rotate.go's closed encrypted-reference
	// wire and exact UTC microsecond binding, without authenticating it here.
	if len(req.ProviderID) == 0 || len(req.ProviderID) > 128 || req.ExpectedVersion == 0 || req.ExpectedVersion == ^uint64(0) || len(req.CredentialEnvelope) == 0 || len(req.CredentialEnvelope) > 32768 || req.Generation == 0 {
		return nil, invalid
	}
	for i := range len(req.ProviderID) {
		if req.ProviderID[i] < '!' || req.ProviderID[i] > '~' {
			return nil, invalid
		}
	}
	if !ssoProviderCredentialsRotateTime(req.IssuedAt) || !ssoProviderCredentialsRotateTime(req.ExpiresAt) || !req.ExpiresAt.After(req.IssuedAt) {
		return nil, invalid
	}
	type reference struct {
		Envelope   string `json:"envelope"`
		Generation string `json:"generation"`
		IssuedAt   string `json:"issuedAt"`
		ExpiresAt  string `json:"expiresAt"`
	}
	type overlap struct {
		Mode string `json:"mode"`
	}
	body, err := json.Marshal(struct {
		ProviderID      string    `json:"providerID"`
		ExpectedVersion uint64    `json:"expectedVersion"`
		Reference       reference `json:"credentialReference"`
		Overlap         overlap   `json:"overlapPolicy"`
	}{req.ProviderID, req.ExpectedVersion, reference{base64.RawURLEncoding.EncodeToString(req.CredentialEnvelope), strconv.FormatUint(req.Generation, 10), req.IssuedAt.Format(time.RFC3339Nano), req.ExpiresAt.Format(time.RFC3339Nano)}, overlap{"none"}})
	if err != nil {
		return nil, invalid
	}
	return body, nil
}

func ssoProviderCredentialsRotateTime(at time.Time) bool {
	return !at.IsZero() && at.UTC().Year() >= 1 && at.UTC().Year() <= 9999 && at == at.UTC().Truncate(time.Microsecond)
}
