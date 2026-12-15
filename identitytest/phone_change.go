package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// PhoneChangeSendRequest selects one original authenticated phone replacement
// send, not enrollment. Client and Origin use PasswordLoginRequest's verified
// loopback TLS profile. Session is the original adopted ordinary session for
// that origin; Client.Jar is neither read nor updated. Device is the original
// parsed native __Host-identity_device Set-Cookie with its issuance attributes.
// Shape checks do not authenticate the device, session or proof.
//
// CSRF is the original stored synchronizer, FlowID is the original session ID,
// and ProofID is the caller's preissued fresh native send-verification proof.
// IdentifierID and both positive, incrementable versions identify the original
// verified predecessor. Both numbers are sent unchanged: only bounded ASCII dial
// shape is checked. The server owns its configured number profile, current
// authority, proof freshness/signature and normalization, including semantic
// same-number rejection. RequestKey is the exact original native send key.
//
// Do not mutate borrowed custody/client configuration while this operation or
// response is in use. The helper does not issue proofs, deliver or capture SMS,
// adopt cookies, retry, or reconstruct original intent from a newer read.
type PhoneChangeSendRequest struct {
	Client                      *http.Client
	Origin                      string
	Session                     SessionFixture
	Device                      *http.Cookie
	CSRF                        string
	RequestKey                  string
	FlowID                      string
	Number                      string
	PreviousNumber              string
	IdentifierID                string
	ExpectedIdentifierVersion   uint64
	ExpectedVerificationVersion uint64
	ProofID                     string
}

// PhoneChangeUpdateRequest selects one logical phone-replacement submission,
// including a wrong-code attempt. Client, Origin, Session and CSRF retain the
// original ordinary-session custody described by PhoneChangeSendRequest. FlowID
// and SendCommandID identify the original accepted change send. Code is the
// caller-supplied original issued code, preserved unchanged with leading zeros;
// the bounded visible-ASCII shape check does not prove possession or correctness.
//
// ProofID is the caller's separately preissued native identity.phone.update
// reauthentication proof, not the proof used for SMS sending. Reason is a native
// registered policy code, not arbitrary text. RequestKey identifies this exact
// logical submission. The server owns proof authenticity, freshness, reason
// admission and command/code custody. The helper has no number selection,
// device issuance, fresh authentication, code capture, recovery or retry loop.
// Any caller-selected repeat retains every original value and the same key;
// a distinct submission uses its own native key, never reconstructed custody.
type PhoneChangeUpdateRequest struct {
	Client        *http.Client
	Origin        string
	Session       SessionFixture
	CSRF          string
	RequestKey    string
	FlowID        string
	SendCommandID identity.CommandID
	Code          string
	ProofID       string
	Reason        string
}

// Format withholds original phone intent, proof, key and credential custody.
func (PhoneChangeSendRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhoneChangeSendRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (PhoneChangeSendRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_change_send_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (PhoneChangeSendRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_change_send_serialization"}
}

// Format withholds original code, proof, key and credential custody.
func (PhoneChangeUpdateRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhoneChangeUpdateRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed credentials and intent.
func (PhoneChangeUpdateRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_change_update_serialization"}
}

// MarshalText denies implicit textual export of borrowed credentials.
func (PhoneChangeUpdateRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_change_update_serialization"}
}

// IdentitytestPhoneChangeSend performs exactly one native authenticated
// POST /v1/phone/send-verification with the closed replacement body and original
// session, device, synchronizer, proof and request key. It is unavailable outside
// tests. Both predecessor versions are encoded as exact decimal strings.
//
// The original HTTP response is returned unread, including denials, conflicts,
// redirects and uncertain results. Nil error means transport completed, not SMS
// delivery or phone replacement. No redirect, body replay, retry, response-cookie
// adoption or fresh proof/device acquisition occurs. The caller interprets and
// promptly closes the response. Never log it: Request retains credentials.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, clears helper-owned
// JSON bytes, cancels remaining IO and closes only cloned idle connections.
// Errors contain fixed text or the original context error, not transport details.
func IdentitytestPhoneChangeSend(owner testing.TB, ctx context.Context, req PhoneChangeSendRequest) (*http.Response, error) {
	if err := phoneVerificationOwner(owner, ctx); err != nil {
		return nil, err
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, identity.InvalidInputError{Field: "phone_change_send"}
	}
	device, err := originalPhoneVerificationDevice(req.Device)
	if err != nil {
		return nil, err
	}
	body, err := phoneChangeSendBody(req)
	if err != nil {
		return nil, err
	}
	owner.Cleanup(func() { clear(body) })
	response, err := postPhoneVerification(owner, ctx, req.Client, req.Origin, req.Session, req.CSRF,
		"/v1/phone/send-verification", req.RequestKey, &device, body)
	if err != nil {
		clear(body)
	}
	return response, err
}

// IdentitytestPhoneChangeUpdate performs exactly one native POST /v1/phone/update
// with the original session/synchronizer, original send/code custody, distinct
// caller-supplied update proof and logical-submission key. It is unavailable
// outside tests. It cannot change the numbers or predecessor versions selected
// by the original send, initiate enrollment or perform code-free recovery.
//
// Response ownership, verified TLS, fixed error sanitization, deadlines and
// cleanup follow IdentitytestPhoneChangeSend. The response is unread and native
// Set-Cookie/CSRF are not adopted even after successful session revocation. No
// automatic retry or proof renewal occurs. Nil error is transport completion,
// not evidence of update, commit, revocation or downstream cleanup.
func IdentitytestPhoneChangeUpdate(owner testing.TB, ctx context.Context, req PhoneChangeUpdateRequest) (*http.Response, error) {
	if err := phoneVerificationOwner(owner, ctx); err != nil {
		return nil, err
	}
	if _, err := identity.NewIdempotencyKey([]byte(req.RequestKey)); err != nil {
		return nil, identity.InvalidInputError{Field: "phone_change_update"}
	}
	body, err := phoneChangeUpdateBody(req)
	if err != nil {
		return nil, err
	}
	owner.Cleanup(func() { clear(body) })
	response, err := postPhoneVerification(owner, ctx, req.Client, req.Origin, req.Session, req.CSRF,
		"/v1/phone/update", req.RequestKey, nil, body)
	if err != nil {
		clear(body)
	}
	return response, err
}

func phoneChangeSendBody(req PhoneChangeSendRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "phone_change_send"}
	if !phoneChangeFlowID(req.FlowID) || !phoneChangeNumber(req.Number) || !phoneChangeNumber(req.PreviousNumber) || req.Number == req.PreviousNumber ||
		req.ExpectedIdentifierVersion == 0 || req.ExpectedIdentifierVersion == ^uint64(0) || req.ExpectedVerificationVersion == 0 || req.ExpectedVerificationVersion == ^uint64(0) {
		return nil, invalid
	}
	if _, err := identity.ParseIdentifierID(req.IdentifierID); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(req.ProofID); err != nil {
		return nil, invalid
	}
	return json.Marshal(struct {
		FlowID                      string `json:"flowID"`
		Number                      string `json:"number"`
		PreviousNumber              string `json:"previousNumber"`
		IdentifierID                string `json:"identifierID"`
		ExpectedIdentifierVersion   string `json:"expectedIdentifierVersion"`
		ExpectedVerificationVersion string `json:"expectedVerificationVersion"`
		ProofID                     string `json:"proofID"`
	}{req.FlowID, req.Number, req.PreviousNumber, req.IdentifierID,
		strconv.FormatUint(req.ExpectedIdentifierVersion, 10), strconv.FormatUint(req.ExpectedVerificationVersion, 10), req.ProofID})
}

func phoneChangeUpdateBody(req PhoneChangeUpdateRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "phone_change_update"}
	if !phoneChangeFlowID(req.FlowID) || len(req.Code) < 4 || len(req.Code) > 128 || len(req.Reason) == 0 || len(req.Reason) > 64 || req.Reason[0] < 'a' || req.Reason[0] > 'z' {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(string(req.SendCommandID)); err != nil {
		return nil, invalid
	}
	if _, err := identity.ParseCommandID(req.ProofID); err != nil {
		return nil, invalid
	}
	for i := range len(req.Code) {
		if req.Code[i] < '!' || req.Code[i] > '~' {
			return nil, invalid
		}
	}
	for i := range len(req.Reason) {
		c := req.Reason[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			continue
		}
		return nil, invalid
	}
	return json.Marshal(struct {
		FlowID        string             `json:"flowID"`
		SendCommandID identity.CommandID `json:"sendCommandID"`
		Code          string             `json:"code"`
		ProofID       string             `json:"proofID"`
		Reason        string             `json:"reason"`
	}{req.FlowID, req.SendCommandID, req.Code, req.ProofID, req.Reason})
}

func phoneChangeFlowID(id string) bool {
	// The change HTTP decoder deliberately selects visible ASCII, not the
	// broader UTF-8 session-flow envelope used by enrollment verification.
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i := range len(id) {
		if id[i] < '!' || id[i] > '~' {
			return false
		}
	}
	return true
}

func phoneChangeNumber(number string) bool {
	// Preserve national input as well as international input; only the
	// server's pinned NumberPolicy may normalize it or choose a region.
	if len(number) == 0 || len(number) > 128 {
		return false
	}
	digits := number
	if digits[0] == '+' {
		digits = digits[1:]
		if len(digits) == 0 || len(digits) > 15 || digits[0] == '0' {
			return false
		}
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}
	return true
}
