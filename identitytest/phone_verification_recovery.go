package identitytest

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/phone"
)

// PhoneVerificationRecoveryRequest selects only original code-free history for
// an existing-account phone verification. Client, Origin, Session and CSRF have
// PhoneVerificationRequest's verified loopback TLS and original ordinary-cookie
// custody requirements. FlowID is the original session ID; Recovery is the
// original opaque native correlation returned for that verification attempt,
// not a newer snapshot or permission to disclose its outcome. Do not mutate
// borrowed inputs or client configuration during use.
//
// The selected http/phone recovery route forbids an idempotency key and accepts
// neither a submitted code nor a fresh proof, device, grant or command. Current
// original-session possession, current CSRF and disclosure policy remain native
// server checks. This request does not select signup, signin, phone replacement
// or password recovery.
type PhoneVerificationRecoveryRequest struct {
	Client   *http.Client
	Origin   string
	Session  SessionFixture
	CSRF     string
	FlowID   string
	Recovery phone.VerificationRecovery
}

// Format withholds session custody, synchronizer and original attempt identity.
func (PhoneVerificationRecoveryRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "identitytest.PhoneVerificationRecoveryRequest([REDACTED])")
}

// MarshalJSON denies implicit export of borrowed custody and original intent.
func (PhoneVerificationRecoveryRequest) MarshalJSON() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_verification_recovery_serialization"}
}

// MarshalText denies implicit textual export of borrowed custody and intent.
func (PhoneVerificationRecoveryRequest) MarshalText() ([]byte, error) {
	return nil, identity.InvalidInputError{Field: "phone_verification_recovery_serialization"}
}

// IdentitytestPhoneVerificationRecovery sends exactly one native POST
// /v1/phone/verify/recover with the original flow and explicit code-free recovery
// projection, exact Origin, original ordinary-session cookie and current CSRF.
// It is unavailable outside tests. It never submits or compares a code, resends
// a challenge, issues or renews proof, creates a command, retries, follows
// redirects or adopts response cookies or synchronizers.
//
// The original response is returned unread and untouched, including denials,
// conflicts, redirects and uncertain outcomes. Nil error means HTTP completed,
// not that the original attempt committed or verified a phone. Interpret the
// native result and promptly close its body. Never log or serialize the response:
// its Request retains session, synchronizer and original attempt correlation.
//
// Earlier context/client deadlines win over the shared eight-second bound,
// including response reads. Test cleanup closes the response, clears owned wire
// bytes, cancels remaining IO and closes only cloned idle connections. It leaves
// borrowed session/client/jar custody unchanged. Errors contain only fixed text
// or original context errors, never transport diagnostics or private input.
func IdentitytestPhoneVerificationRecovery(owner testing.TB, ctx context.Context, req PhoneVerificationRecoveryRequest) (*http.Response, error) {
	if err := phoneVerificationOwner(owner, ctx); err != nil {
		return nil, err
	}
	body, err := phoneVerificationRecoveryBody(req)
	if err != nil {
		return nil, err
	}
	owner.Cleanup(func() { clear(body) })
	response, err := postPhoneVerification(owner, ctx, req.Client, req.Origin, req.Session, req.CSRF,
		"/v1/phone/verify/recover", "", nil, body)
	if err != nil {
		clear(body)
		return nil, err
	}
	return response, nil
}

type phoneVerificationRecoveryWire struct {
	SendCommandID    identity.CommandID               `json:"sendCommandID"`
	Attempt          phoneVerificationRecoveryAttempt `json:"attempt"`
	ExpectedVersion  uint64                           `json:"expectedVersion"`
	DigestKeyVersion uint32                           `json:"digestKeyVersion"`
	ScopeDigest      [32]byte                         `json:"scopeDigest"`
}

type phoneVerificationRecoveryAttempt struct {
	TenantID              identity.TenantID  `json:"tenantID"`
	CommandID             identity.CommandID `json:"commandID"`
	AttemptID             string             `json:"attemptID"`
	Fingerprint           string             `json:"fingerprint"`
	FingerprintKeyVersion uint32             `json:"fingerprintKeyVersion"`
}

func phoneVerificationRecoveryBody(req PhoneVerificationRecoveryRequest) ([]byte, error) {
	invalid := identity.InvalidInputError{Field: "phone_verification_recovery"}
	if !phoneVerificationFlowID(req.FlowID) {
		return nil, invalid
	}
	original, err := req.Recovery.Bindings()
	if err != nil {
		return nil, invalid
	}
	// http/phone's selected recovery decoder requires exactly these original
	// scalar fields and a 32-item integer array. OTP's opaque attempt handles
	// intentionally deny implicit JSON export; this explicit transport owns it.
	wire := phoneVerificationRecoveryWire{
		SendCommandID: original.SendCommandID,
		Attempt: phoneVerificationRecoveryAttempt{TenantID: original.Attempt.TenantID, CommandID: original.Attempt.CommandID,
			AttemptID: string(original.Attempt.AttemptID), Fingerprint: string(original.Attempt.Fingerprint),
			FingerprintKeyVersion: original.Attempt.FingerprintKeyVersion},
		ExpectedVersion: original.ExpectedVersion, DigestKeyVersion: original.DigestKeyVersion, ScopeDigest: original.ScopeDigest,
	}
	body, err := json.Marshal(struct {
		FlowID   string                        `json:"flowID"`
		Recovery phoneVerificationRecoveryWire `json:"recovery"`
	}{FlowID: req.FlowID, Recovery: wire})
	if err != nil || len(body) > maximumPasswordLoginBytes {
		return nil, invalid
	}
	return body, nil
}
