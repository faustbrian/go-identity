package ssohttp

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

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
// unchanged across retries; command identity, grant expiry and disclosure remain
// native-owned. Issuance does not consume the capability or create a session.
type BreakGlassIssueRequest struct {
	OrganizationID organization.ID
	PolicyVersion  uint64
	Recipient      identity.UserID
	Reason         string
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
	if len(body) != 4 || key == (identity.IdempotencyKey{}) {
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
	if !providerUpdateString(body, "recipient", &recipient, true) || !directoryProviderID(sso.ProviderID(recipient)) {
		return invalid()
	}
	if !providerUpdateString(body, "reason", &reason, true) {
		return invalid()
	}
	// Match the native BreakGlassIssueService reason profile without trimming or
	// normalizing its protected intent: at most 1024 UTF-8 bytes, not code points.
	if len(reason) > 1024 || !utf8.ValidString(reason) || strings.TrimSpace(reason) == "" || strings.IndexFunc(reason, unicode.IsControl) >= 0 {
		return invalid()
	}
	return BreakGlassIssueRequest{
		OrganizationID: organization.ID(organizationID), PolicyVersion: policyVersion,
		Recipient: identity.UserID(recipient), Reason: reason, Key: key,
	}, nil
}
