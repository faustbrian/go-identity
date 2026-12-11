package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// EmailAddressRemoveRequest selects one original ordinary-cookie self email
// removal. Client and Origin use PasswordLoginRequest's canonical verified
// loopback TLS profile. Client.Jar must be the caller's nonnil isolated browser
// jar, including a CookieJar from IdentitytestCookies. The helper borrows that
// jar, never replaces it or manufactures cookie or authentication authority.
// Do not mutate inputs/client configuration or share the jar with another
// concurrent session dialog while the request or response is in use.
//
// ProofID is a preissued genuine native reauthentication proof ID for this
// removal; parsing its canonical command-ID shape grants no authority. The
// server owns signature, target, freshness and current authorization checks.
// AddressID and both positive, incrementable versions are the original selected
// address intent. Reason is a registered server reason: 1..64 ASCII bytes,
// starting with a lowercase letter, then lowercase letters, digits, '-', '_'
// or '.'. This helper validates structure only, not the server's allowlist.
// CSRF is the caller's native synchronizer; RequestKey is the exact original
// 1..256-byte HTTP token key. An intentional retry preserves all original inputs,
// including proof ID, address, versions, reason and key, as required by the
// native removal contract. Never rebuild original intent from a newer read.
type EmailAddressRemoveRequest struct {
	Client                      *http.Client
	Origin                      string
	CSRF                        string
	RequestKey                  string
	ProofID                     string
	AddressID                   string
	ExpectedIdentifierVersion   uint64
	ExpectedVerificationVersion uint64
	Reason                      string
}

// Format withholds proof, synchronizer, key, address and borrowed client custody.
func (EmailAddressRemoveRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.EmailAddressRemoveRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (EmailAddressRemoveRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "email_address_remove_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (EmailAddressRemoveRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "email_address_remove_serialization"}
}

// IdentitytestEmailAddressRemove sends exactly one POST /v1/email/address-remove
// with the original jar, exact Origin, caller-supplied CSRF/key and preissued
// proof ID. It is unavailable outside tests. The native self-removal profile
// is fixed to leave-unassigned and preserve-verified-email, with canonical
// decimal version strings. There is no administrative target, replacement,
// proof issuance, cookie minting, redirect, automatic retry or replayable body.
//
// The original response is returned unread and untouched, including denials,
// conflicts, uncertain commits, replay acknowledgements and proof headers. Nil
// error means HTTP completed, not that removal committed or cleanup finished.
// The caller must interpret the native result and promptly close the body.
// Never log or serialize the response: its Request retains credentials and key.
// Native response cookies pass through the original jar's own policy; the
// helper does not synthesize cookie changes or adopt replacement proof itself.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, cancels remaining
// IO and closes only the cloned transport's idle connections, not the original
// client/jar or server session. Errors contain only fixed text or original
// context errors, never transport details, URLs, credentials or response data.
func IdentitytestEmailAddressRemove(owner testing.TB, ctx context.Context, req EmailAddressRemoveRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "email_address_remove"}
	origin, transport, err := validateVerifiedLoopbackClient(req.Client, req.Origin)
	if err != nil {
		return nil, invalid
	}
	if req.Client.Jar == nil || (reflect.ValueOf(req.Client.Jar).Kind() == reflect.Pointer && reflect.ValueOf(req.Client.Jar).IsNil()) {
		return nil, invalid
	}
	if _, err := session.ParseCSRFToken(req.CSRF); err != nil {
		return nil, invalid
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, invalid
	}
	body, err := emailAddressRemoveBody(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	response, err := sendEmailAddressRemove(owner, ctx, client, origin, req, body)
	if err != nil {
		cancel()
		return nil, err
	}
	return response, nil
}

func emailAddressRemoveBody(req EmailAddressRemoveRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "email_address_remove"}
	if _, err := identity.ParseCommandID(req.ProofID); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseIdentifierID(req.AddressID); err != nil {
		return nil, invalid
	}
	if req.ExpectedIdentifierVersion == 0 || req.ExpectedIdentifierVersion == ^uint64(0) || req.ExpectedVerificationVersion == 0 || req.ExpectedVerificationVersion == ^uint64(0) {
		return nil, invalid
	}
	// email.AddressRemoveRequest's native validation owns this reason grammar;
	// the HTTP decoder alone checks only its maximum length.
	if !validEmailAddressRemoveReason(req.Reason) {
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		ProofID                     string `json:"proofID"`
		AddressID                   string `json:"addressID"`
		ExpectedIdentifierVersion   string `json:"expectedIdentifierVersion"`
		ExpectedVerificationVersion string `json:"expectedVerificationVersion"`
		Reason                      string `json:"reason"`
		PrimaryDisposition          string `json:"primaryDisposition"`
		RecoveryDisposition         string `json:"recoveryDisposition"`
	}{req.ProofID, req.AddressID, strconv.FormatUint(req.ExpectedIdentifierVersion, 10), strconv.FormatUint(req.ExpectedVerificationVersion, 10), req.Reason, "leave-unassigned", "preserve-verified-email"})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return body, nil
}

func validEmailAddressRemoveReason(reason string) bool {
	if len(reason) == 0 || len(reason) > 64 || reason[0] < 'a' || reason[0] > 'z' {
		return false
	}
	for i := range len(reason) {
		c := reason[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func sendEmailAddressRemove(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, input EmailAddressRemoveRequest, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/email/address-remove", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "email_address_remove"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", input.CSRF)
	request.Header.Set("Idempotency-Key", input.RequestKey)
	// Native original-key coordination is not permission for net/http to replay
	// a sent proof-bearing POST after uncertain IO. Only the caller chooses retry.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
