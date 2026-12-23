package ssohttp

import (
	"encoding/json"
	"fmt"
	"math"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
)

// BreakGlassIssueRequest preserves one original keyed issuance intent. The
// organization only corroborates the native owner's trusted scope; the named
// recipient gains no authority from this request. PolicyVersion is the expected
// enforcement revision, not the administrative authorization policy version.
// Reason is protected input and must not be logged. Retain every field and Key
// unchanged across retries; command identity and disclosure remain native-owned.
// ExpiresAt optionally shortens the grant (zero is the full fifteen minutes).
// Issuance does not consume the capability or create a session.
type BreakGlassIssueRequest struct {
	OrganizationID organization.ID
	PolicyVersion  uint64
	Recipient      identity.UserID
	Reason         string
	ExpiresAt      time.Time
	Key            identity.IdempotencyKey
}

func (BreakGlassIssueRequest) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("ssohttp.BreakGlassIssueRequest(redacted)"))
}
func (BreakGlassIssueRequest) MarshalJSON() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}
func (BreakGlassIssueRequest) MarshalText() ([]byte, error) {
	return nil, sso.ErrSensitiveSerialization
}

// The outer RequestDecoder bounds JSON and rejects duplicates, case aliases,
// invalid UTF-8/surrogates and body idempotency alternatives before this handoff.
func breakGlassIssueDecode(body map[string]json.RawMessage, key identity.IdempotencyKey) (BreakGlassIssueRequest, error) {
	invalid := func() (BreakGlassIssueRequest, error) {
		return BreakGlassIssueRequest{}, identityhttp.ErrInvalidInput
	}
	if len(body) != 4 && len(body) != 5 || key == (identity.IdempotencyKey{}) {
		return invalid()
	}
	var expiresAt time.Time
	if raw, ok := body["expiresAt"]; ok {
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return invalid()
		}
		parsed, err := time.Parse(time.RFC3339, text)
		// Whole-second UTC only, as the native bound requires; the canonical
		// spelling keeps retries byte-stable.
		if err != nil || parsed.UTC().Format(time.RFC3339) != text {
			return invalid()
		}
		expiresAt = parsed.UTC()
	} else if len(body) != 4 {
		return invalid()
	}

	var organizationID, recipient, reason string
	var policyVersion uint64
	if !providerUpdateString(body, "organizationID", &organizationID, true) || !directoryProviderID(sso.ProviderID(organizationID)) {
		return invalid()
	}
	if json.Unmarshal(body["policyVersion"], &policyVersion) != nil || policyVersion == 0 || policyVersion == math.MaxUint64 {
		return invalid()
	}
	if !providerUpdateString(body, "recipient", &recipient, true) || !sso.ValidBreakGlassRecipient(identity.UserID(recipient)) {
		return invalid()
	}
	if !providerUpdateString(body, "reason", &reason, true) {
		return invalid()
	}
	// Match the native reason profile exactly, without trimming or normalizing
	// its protected intent: at most 1024 UTF-8 bytes and no Cc, Cf, Zl or Zp.
	if sso.ValidateBreakGlassReason(reason) != nil {
		return invalid()
	}
	return BreakGlassIssueRequest{
		OrganizationID: organization.ID(organizationID), PolicyVersion: policyVersion,
		Recipient: identity.UserID(recipient), Reason: reason, ExpiresAt: expiresAt, Key: key,
	}, nil
}
