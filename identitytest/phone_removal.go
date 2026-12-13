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

// PhoneRemovalRequest selects one original ordinary-cookie phone self-removal.
// Client and Origin use PasswordLoginRequest's canonical verified loopback TLS
// profile. Client.Jar must be the caller's nonnil isolated browser jar, including
// a CookieJar from IdentitytestCookies. The helper borrows that original jar;
// it neither replaces it nor manufactures authentication or cookie authority.
// Do not mutate inputs/client configuration or share the jar with another
// concurrent session dialog while the request or response is in use.
//
// ProofID is the caller's preissued genuine native fresh reauthentication proof
// ID for this removal. IdentifierID, Number and both positive, incrementable
// versions are the original selected intent. Number is sent unchanged, never
// normalized: only bounded ASCII dial shape is checked here. The server owns
// its configured number profile, national-region policy, metadata validity,
// current authority and proof signature, target and freshness. Reason is a
// registered server code: 1..64 ASCII bytes, starting with a lowercase letter,
// then lowercase letters, digits, '-', '_' or '.'. Structure is not allowlisting.
// CSRF is the caller's native synchronizer; RequestKey is the exact original
// 1..256-byte HTTP token key. Any caller-chosen retry must preserve every original
// value, including proof, number, identifier, versions, reason and key. Never
// reconstruct original intent from a newer read.
type PhoneRemovalRequest struct {
	Client                      *http.Client
	Origin                      string
	CSRF                        string
	RequestKey                  string
	ProofID                     string
	Number                      string
	IdentifierID                string
	ExpectedIdentifierVersion   uint64
	ExpectedVerificationVersion uint64
	Reason                      string
}

// Format withholds proof, synchronizer, key, phone and borrowed client custody.
func (PhoneRemovalRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhoneRemovalRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and fixture data.
func (PhoneRemovalRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_removal_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (PhoneRemovalRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_removal_serialization"}
}

// IdentitytestPhoneRemoval sends exactly one native POST /v1/phone/remove with
// the original jar, exact Origin, caller-supplied CSRF/key and preissued proof ID.
// It is unavailable outside tests. Its closed six-field body preserves original
// intent with canonical decimal version strings. There is no administrative
// target, proof issuance, cookie minting, redirect, automatic retry or replayable
// body. Native response cookies follow the original jar's own policy.
//
// The original response is returned unread and untouched, including refusals,
// conflicts, uncertain commits and replay acknowledgements. Nil error means HTTP
// completed, not that removal committed or downstream cleanup finished. The
// caller must interpret the native result and promptly close the body. Never
// log or serialize the response: its Request retains credentials and key.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, clears helper-owned
// wire bytes, cancels remaining IO and closes only cloned idle connections, not
// the original client/jar or server session. Errors contain only fixed text or
// original context errors, never transport details, URLs or response data.
func IdentitytestPhoneRemoval(owner testing.TB, ctx context.Context, req PhoneRemovalRequest) (*http.Response, error) {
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
	invalid := identity.InvalidInputError{Field: "phone_removal"}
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
	body, err := phoneRemovalBody(req)
	if err != nil {
		return nil, err
	}
	ctx, cancel, client := newLoginClient(owner, ctx, req.Client, transport)
	owner.Cleanup(func() { clear(body) })
	response, err := sendPhoneRemoval(owner, ctx, client, origin, req, body)
	if err != nil {
		clear(body)
		cancel()
		return nil, err
	}
	return response, nil
}

func phoneRemovalBody(req PhoneRemovalRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "phone_removal"}
	if _, err := identity.ParseCommandID(req.ProofID); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseIdentifierID(req.IdentifierID); err != nil {
		return nil, invalid
	}
	if req.ExpectedIdentifierVersion == 0 || req.ExpectedIdentifierVersion == ^uint64(0) || req.ExpectedVerificationVersion == 0 || req.ExpectedVerificationVersion == ^uint64(0) {
		return nil, invalid
	}
	// phone.NumberPolicy.Canonicalize owns the ASCII dial envelope. Only shape
	// is checked here: native configuration and frozen metadata remain server-owned.
	if len(req.Number) == 0 || len(req.Number) > 128 {
		return nil, invalid
	}
	digits := req.Number
	if digits[0] == '+' {
		digits = digits[1:]
		if len(digits) == 0 || len(digits) > 15 || digits[0] == '0' {
			return nil, invalid
		}
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return nil, invalid
		}
	}
	// phone.NewRemoveRequest owns the registered reason grammar; parsing it
	// cannot establish the server's allowlist or permission to remove anything.
	if len(req.Reason) == 0 || len(req.Reason) > 64 || req.Reason[0] < 'a' || req.Reason[0] > 'z' {
		return nil, invalid
	}
	for i := range len(req.Reason) {
		c := req.Reason[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			continue
		}
		return nil, invalid
	}
	body, err := json.Marshal(struct {
		Number                      string `json:"number"`
		IdentifierID                string `json:"identifierID"`
		ExpectedIdentifierVersion   string `json:"expectedIdentifierVersion"`
		ExpectedVerificationVersion string `json:"expectedVerificationVersion"`
		ProofID                     string `json:"proofID"`
		Reason                      string `json:"reason"`
	}{req.Number, req.IdentifierID, strconv.FormatUint(req.ExpectedIdentifierVersion, 10), strconv.FormatUint(req.ExpectedVerificationVersion, 10), req.ProofID, req.Reason})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return body, nil
}

func sendPhoneRemoval(owner testing.TB, ctx context.Context, client *http.Client, origin *url.URL, input PhoneRemovalRequest, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, origin.String()+"/v1/phone/remove", bytes.NewReader(body))
	if err != nil {
		return nil, identity.InvalidInputError{Field: "phone_removal"}
	}
	request.Header.Set("Origin", origin.String())
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", input.CSRF)
	request.Header.Set("Idempotency-Key", input.RequestKey)
	// Native original-key coordination does not permit net/http to replay a
	// sent proof-bearing POST after uncertain IO. Only the caller chooses retry.
	request.GetBody = nil
	response, err := client.Do(request)
	if err != nil {
		return nil, passwordLoginError(ctx)
	}
	owner.Cleanup(func() { _ = response.Body.Close() })
	return response, nil
}
