package postgres

import (
	"encoding/base64"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

const (
	ssoBreakGlassIssueID               = "identity.sso.break-glass.issue"
	ssoBreakGlassConsumeID             = "identity.sso.break-glass.consume"
	ssoBreakGlassIssueAudit            = "identity.sso.issue_break_glass"
	ssoBreakGlassIssueProfile          = "identity-sso-break-glass-issue-v1"
	ssoBreakGlassIssueVersionedProfile = "identity-sso-break-glass-issue-v2"
	ssoBreakGlassAudience              = "identity.sso.break-glass"
	ssoBreakGlassPolicyVersion         = "sso.break-glass.policy-version"
	ssoBreakGlassIssuedAt              = "sso.break-glass.issued-at"
	ssoBreakGlassReasonDigest          = "sso.break-glass.reason-digest"
	ssoBreakGlassExpiresAt             = "sso.break-glass.expires-at"
	ssoBreakGlassLifetime              = 15 * time.Minute
	ssoBreakGlassKeyedIssuePrefix      = "sso-issue-keyed-v1_"
)

// SSOBreakGlassIssueOperation selects issuance only. The command record is an
// existing organization, the subject is the named recipient and the human
// actor is the issuer. A successful receipt leaves the enforcement revision
// unchanged; the exact owner independently proves permission and freshness.
func SSOBreakGlassIssueOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: ssoBreakGlassIssueID, SchemaID: ssoBreakGlassIssueID + ".native-v1",
		SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequentialOrUnchanged}
}

// SSOBreakGlassIssueDescriptor names the native break-glass issue owner.
func SSOBreakGlassIssueDescriptor() ContributorDescriptor {
	return ContributorDescriptor{Owner: "sso/postgres", ContractID: "identity.sso.break-glass", Version: 1}
}

// SSOBreakGlassIssueIntent freezes the enforcement revision (not the caller's
// authorization revision), original issuance time and a protected reason
// commitment. The SSO owner must key the commitment and retain any required
// reason evidence separately. Neither a raw reason nor a secret enters Work.
//
// ExpiresAt optionally shortens the grant: when set it must be a whole-second
// UTC instant after IssuedAt and at most fifteen minutes after it, and it is
// bound into the intent so a retry cannot change it. Zero selects exactly
// fifteen minutes and encodes the original three-field intent unchanged; an
// ExpiresAt exactly at the bound encodes as that same three-field intent.
type SSOBreakGlassIssueIntent struct {
	PolicyVersion uint64
	IssuedAt      time.Time
	ReasonDigest  [32]byte
	ExpiresAt     time.Time
}

// expiry returns the grant's exact expiry: ExpiresAt when set, otherwise the
// fifteen-minute bound.
func (i SSOBreakGlassIssueIntent) expiry() time.Time {
	if i.ExpiresAt.IsZero() {
		return i.IssuedAt.Add(ssoBreakGlassLifetime)
	}
	return i.ExpiresAt
}

// SSOBreakGlassIssueFields encodes the only accepted original issuance intent.
func SSOBreakGlassIssueFields(intent SSOBreakGlassIssueIntent) ([]identity.FeatureField, error) {
	if intent.PolicyVersion == 0 || intent.PolicyVersion == ^uint64(0) || intent.ReasonDigest == ([32]byte{}) ||
		!validSAMLLogoutRelayInstant(intent.IssuedAt) || !validSAMLLogoutRelayInstant(intent.IssuedAt.Add(ssoBreakGlassLifetime)) {
		return nil, invalidPlan()
	}
	if !intent.ExpiresAt.IsZero() && (!validSAMLLogoutRelayInstant(intent.ExpiresAt) || !intent.ExpiresAt.After(intent.IssuedAt) ||
		intent.ExpiresAt.After(intent.IssuedAt.Add(ssoBreakGlassLifetime))) {
		return nil, invalidPlan()
	}
	// One canonical form: an expiry exactly at the bound is the default
	// three-field intent, never a second encoding of the same grant.
	if intent.ExpiresAt.Equal(intent.IssuedAt.Add(ssoBreakGlassLifetime)) {
		intent.ExpiresAt = time.Time{}
	}
	digest := intent.ReasonDigest
	fields := []identity.FeatureField{
		{Name: ssoBreakGlassIssuedAt, Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: intent.IssuedAt}},
		{Name: ssoBreakGlassPolicyVersion, Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: intent.PolicyVersion}},
		{Name: ssoBreakGlassReasonDigest, Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: digest[:]}},
	}
	if !intent.ExpiresAt.IsZero() {
		// Feature commands keep fields in name order; expires-at sorts first.
		fields = append([]identity.FeatureField{{Name: ssoBreakGlassExpiresAt, Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: intent.ExpiresAt}}}, fields...)
	}
	return fields, nil
}

func validSSOBreakGlassIssueBinding(b identity.CommandBinding) bool {
	return b.ValidateFor(SSOBreakGlassIssueOperation()) == nil && b.ActorKind == authorization.SubjectUser &&
		b.AnonymousFlowID == "" && queryScopeText(b.RecordID)
}

// SSOBreakGlassIssueGrantCorrelation returns the correlation to sign for a
// native break-glass issuance. Keyed requests keep their full custody marker
// in the journal binding, while the grant must name the original command that
// consumption reads. Ordinary issuance retains its existing correlation. This
// checks the binding's shape only; it does not authenticate keyed custody or
// authorize issuing a grant.
func SSOBreakGlassIssueGrantCorrelation(b identity.CommandBinding) (string, error) {
	if !validSSOBreakGlassIssueBinding(b) {
		return "", invalidPlan()
	}
	suffix, keyed := strings.CutPrefix(b.CorrelationID, ssoBreakGlassKeyedIssuePrefix)
	if !keyed {
		return b.CorrelationID, nil
	}
	var digest [32]byte
	if len(suffix) != base64.RawURLEncoding.EncodedLen(len(digest)) {
		return "", invalidPlan()
	}
	n, err := base64.RawURLEncoding.Strict().Decode(digest[:], []byte(suffix))
	if err != nil || n != len(digest) || digest == ([32]byte{}) {
		return "", invalidPlan()
	}
	return string(b.CommandID), nil
}

func breakGlassIssueSelected(f *FeatureRegistration) bool {
	return f != nil && f.Operation == SSOBreakGlassIssueOperation()
}

func validSSOBreakGlassIssueBase(b identity.CommandBinding, p CommandPlan) bool {
	return validSSOBreakGlassIssueBinding(b) && breakGlassIssueSelected(p.Feature) &&
		p.SSOBreakGlassPolicyVersion != ^uint64(0) &&
		p.Feature.Contributor == SSOBreakGlassIssueDescriptor() && validSSOBreakGlassAuditBase(p, ssoBreakGlassIssueAudit)
}

func validSSOBreakGlassAuditBase(p CommandPlan, action string) bool {
	return p.SubjectType == "organization" && p.Lifecycle == nil &&
		len(p.Audits) == 1 && p.Audits[0].EventType == action && p.Audits[0].RetentionClass == "protected" &&
		p.Audits[0].EventIndex == 0 && p.Audits[0].Required && p.SCIMBulkDenial == 0 && p.SCIMUserUpdate == nil &&
		p.APIKeyVerification == nil && p.OrganizationInvitationOrigin == nil && p.MFACompletion == nil && p.MFAContinuation == nil &&
		p.MagicLinkRegistration == nil && p.PasskeyRegistration == nil && !p.SignupAcceptance && !p.MagicLinkRequestAcceptance &&
		p.IdentifierAdmission == nil && p.Delivery == nil && p.Capability == nil && p.AccountLinkState == nil &&
		p.OTP == nil && p.RiskEvidence == nil && p.CaptchaEvidence == nil && p.CommandCounters == nil && !p.CaptchaReplayReservation
}

func validSSOBreakGlassIssuance(i *CapabilityIssuancePlan) bool {
	return validCapabilityIssuancePlan(i) && len(i.Grants) == 1 && i.Grants[0].Purpose == ssoBreakGlassConsumeID &&
		i.RegistrationUserID == "" && i.ResetRecipientUserID == "" && i.MagicLinkRecipientUserID == "" && i.MFAContinuationUserID == ""
}

func validSSOBreakGlassIssuePlan(b identity.CommandBinding, p CommandPlan) bool {
	return validSSOBreakGlassIssueBase(b, p) && validSSOBreakGlassIssuance(p.CapabilityIssuance)
}

func decodeSSOBreakGlassIssue(command identity.Command) (SSOBreakGlassIssueIntent, bool) {
	f, ok := command.Feature()
	_, token := command.SessionToken()
	_, cookie := command.PreAuthCookie()
	_, code := command.OneTimeCode()
	_, recovery := command.RecoveryCode()
	if !ok || f.Operation != SSOBreakGlassIssueOperation() || !validSSOBreakGlassIssueBinding(f.Binding) ||
		len(f.Fields) < 3 || len(f.Fields) > 4 || token || cookie || code || recovery {
		return SSOBreakGlassIssueIntent{}, false
	}
	var intent SSOBreakGlassIssueIntent
	for _, field := range f.Fields {
		switch field.Name {
		case ssoBreakGlassIssuedAt:
			intent.IssuedAt = field.Value.Time
		case ssoBreakGlassPolicyVersion:
			intent.PolicyVersion = field.Value.Uint64
		case ssoBreakGlassReasonDigest:
			if len(field.Value.Bytes) != len(intent.ReasonDigest) {
				return SSOBreakGlassIssueIntent{}, false
			}
			intent.ReasonDigest = [32]byte(field.Value.Bytes)
		case ssoBreakGlassExpiresAt:
			intent.ExpiresAt = field.Value.Time
		}
	}
	exact, err := SSOBreakGlassIssueFields(intent)
	if err != nil || !slices.EqualFunc(f.Fields, exact, equalSAMLIDPLogoutField) {
		return SSOBreakGlassIssueIntent{}, false
	}
	return intent, true
}

func validSSOBreakGlassIssueCommand(command identity.Command, plan CommandPlan) bool {
	intent, ok := decodeSSOBreakGlassIssue(command)
	if !ok {
		return false
	}
	f, _ := command.Feature()
	return validSSOBreakGlassIssuePlan(f.Binding, plan) &&
		plan.SSOBreakGlassPolicyVersion == intent.PolicyVersion &&
		plan.CapabilityIssuance.Grants[0].ExpiresAt.Equal(intent.expiry())
}

func validSSOBreakGlassIssueGrant(b identity.CommandBinding, intent SSOBreakGlassIssueIntent, p capability.Payload) bool {
	correlation, err := SSOBreakGlassIssueGrantCorrelation(b)
	if err != nil {
		return false
	}
	return p.Version == 1 && p.Operation == ssoBreakGlassConsumeID && p.Resource == b.RecordID && p.Subject == string(b.UserID) &&
		p.Tenant == string(b.TenantID) && p.CorrelationID == correlation && !p.Bearer && p.MaxUses == 1 &&
		len(p.Audiences) == 1 && p.Audiences[0] == ssoBreakGlassAudience &&
		p.IssuedAt == intent.IssuedAt && p.NotBefore == intent.IssuedAt && p.ExpiresAt == intent.expiry() &&
		len(p.Caveats) == 1 && p.Caveats[ssoBreakGlassPolicyVersion] == strconv.FormatUint(intent.PolicyVersion, 10)
}
