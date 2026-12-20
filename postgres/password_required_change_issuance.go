package postgres

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"time"

	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
)

// PasswordRequiredChangeIssuanceIntent is the exact original signin's passive
// declaration, not proof of comparison or permission to issue. Generation names
// the existing user-wide password requirement. ScopeDigest commits the native
// owner's complete original browser/identifier/policy/credential child scope.
type PasswordRequiredChangeIssuanceIntent struct {
	Replacement                                      CredentialReplacementIntent
	UserAuthorityVersion, IdentifierAuthorityVersion uint64
	Generation                                       uint64
	ID                                               identity.CommandID
	ScopeDigest                                      [32]byte
	IssuedAt, ExpiresAt                              time.Time
}

// PasswordRequiredChangeIssuanceContributor is only the native password owner's
// restricted alternative to ordinary signin. It must compare the real current
// password, prove original browser possession, preserve current risk/account/
// identifier/policy authority and consume pre-auth in the same Work. It may
// issue only this original short one-use child and must recheck before commit.
// A scalar result, arbitrary feature owner or MFA continuation cannot select it.
type PasswordRequiredChangeIssuanceContributor interface {
	FeatureCommitContributor
	PasswordRequiredChangeIssuance(identity.Command) (PasswordRequiredChangeIssuanceIntent, error)
}

type passwordRequiredChangeAdmission struct {
	owner  PasswordRequiredChangeIssuanceContributor
	intent PasswordRequiredChangeIssuanceIntent
}

func requiredPasswordChangeIssuanceSelected(p CommandPlan) bool {
	return p.CapabilityIssuance != nil && p.CapabilityIssuance.RequiredPasswordChangeUserID != ""
}

func validRequiredPasswordChangeIssuance(b identity.CommandBinding, p CommandPlan) bool {
	if !requiredPasswordChangeIssuanceSelected(p) {
		return true
	}
	i := p.CapabilityIssuance
	if len(i.Grants) != 1 {
		return false
	}
	if _, err := identity.ParseCommandID(i.Grants[0].CapabilityID); err != nil {
		return false
	}
	op := identity.FeatureOperation{Owner: "identity/password", OperationID: "identity.password.signin", SchemaID: "password-signin", SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectAnonymousFlow, RecordRequirement: identity.FeatureRecordOmitted}
	return b.ValidateFor(op) == nil && p.Feature != nil && p.Feature.Operation == op && p.Feature.Contributor == (ContributorDescriptor{Owner: "identity/password/postgres", ContractID: "identity.password", Version: 1}) && p.SubjectType == "authentication_attempt" && p.MFAContinuation == nil && p.Capability == nil && p.OTP == nil && p.Delivery == nil && p.Lifecycle != nil && *p.Lifecycle == (LifecyclePlan{EventType: "password.change.required.v1"}) && validCapabilityIssuancePlan(i) && len(i.Grants) == 1 && i.Grants[0].Purpose == "identity.password.change"
}

// PasswordRequiredChangeIssuanceFields binds the exact pending predecessor and
// child declaration into the original password-signin command fingerprint.
// This validates structure only and supplies no password or issuance authority.
func PasswordRequiredChangeIssuanceFields(s PasswordRequiredChangeIssuanceIntent) ([]identity.FeatureField, error) {
	fields, err := CredentialReplacementFields(s.Replacement)
	_, idErr := identity.ParseCommandID(string(s.ID))
	if err != nil || idErr != nil || s.Generation == 0 || s.Generation > s.Replacement.Credential.Version || s.UserAuthorityVersion == 0 || s.IdentifierAuthorityVersion == 0 || s.ScopeDigest == ([32]byte{}) || !postgresExactTime(s.IssuedAt) || !postgresExactTime(s.ExpiresAt) || s.IssuedAt.Nanosecond() != 0 || s.ExpiresAt.Nanosecond() != 0 || s.IssuedAt.Unix() <= 0 || !s.ExpiresAt.After(s.IssuedAt) || s.ExpiresAt.Sub(s.IssuedAt) > 5*time.Minute {
		return nil, invalidPlan()
	}
	return append(fields,
		identity.FeatureField{Name: "required-change.user-authority", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.UserAuthorityVersion}},
		identity.FeatureField{Name: "required-change.identifier-authority", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.IdentifierAuthorityVersion}},
		identity.FeatureField{Name: "required-change.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.Generation}},
		identity.FeatureField{Name: "required-change.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.ID)}},
		identity.FeatureField{Name: "required-change.scope", Value: identity.FeatureValue{Kind: identity.FeatureBytes, Bytes: append([]byte(nil), s.ScopeDigest[:]...)}},
		identity.FeatureField{Name: "required-change.issued-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: s.IssuedAt}},
		identity.FeatureField{Name: "required-change.expires-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: s.ExpiresAt}}), nil
}

func validateRequiredPasswordChangeIssuance(owner FeatureExecutionContributor, c identity.Command, p CommandPlan) (PasswordRequiredChangeIssuanceIntent, error) {
	native, ok := owner.(PasswordRequiredChangeIssuanceContributor)
	f, feature := c.PasswordSigninFeature()
	secret, _, custody := c.PasswordSigninCustody()
	if !ok || !feature || !custody || secret.Len() == 0 || !validRequiredPasswordChangeIssuance(f.Binding, p) || p.CapabilityIssuance == nil {
		return PasswordRequiredChangeIssuanceIntent{}, invalidPlan()
	}
	s, err := native.PasswordRequiredChangeIssuance(c)
	fields, fieldErr := PasswordRequiredChangeIssuanceFields(s)
	if err != nil || fieldErr != nil || s.Replacement.Credential.TenantID != f.Binding.TenantID || s.Replacement.Credential.UserID != p.CapabilityIssuance.RequiredPasswordChangeUserID || p.CapabilityIssuance.Grants[0].CapabilityID != string(s.ID) || p.CapabilityIssuance.Grants[0].ExpiresAt != s.ExpiresAt {
		return PasswordRequiredChangeIssuanceIntent{}, invalidPlan()
	}
	count := 0
	for _, field := range f.Fields {
		if !strings.HasPrefix(field.Name, "credential.") && !strings.HasPrefix(field.Name, "required-change.") {
			continue
		}
		count++
		matched := false
		for _, expected := range fields {
			a, b := field.Value, expected.Value
			if field.Name == expected.Name && a.Kind == b.Kind && a.Text == b.Text && a.Uint64 == b.Uint64 && a.Int64 == b.Int64 && a.Bool == b.Bool && a.Time == b.Time && bytes.Equal(a.Bytes, b.Bytes) {
				matched = true
				break
			}
		}
		if !matched {
			return PasswordRequiredChangeIssuanceIntent{}, invalidPlan()
		}
	}
	if count != len(fields) {
		return PasswordRequiredChangeIssuanceIntent{}, invalidPlan()
	}
	return s, nil
}

// RequirePasswordRequiredChangeRecipient records only this protected native
// invocation's current exact pending-password fence. It neither compares a
// password nor consumes pre-auth. The native owner must already prove both and
// propagate every error; all locks remain owned by the original coordinator.
func (w Work) RequirePasswordRequiredChangeRecipient(ctx context.Context, owner PasswordRequiredChangeIssuanceContributor, recipient RecipientRecord) (time.Time, error) {
	b, _, _, err := w.FeatureCommandIdentity(owner)
	if err != nil || ctx == nil || w.state.featureApplyCommand == nil {
		return time.Time{}, invalidWork()
	}
	p := w.state.execution.reservation.plan.snapshot()
	s, err := validateRequiredPasswordChangeIssuance(owner, *w.state.featureApplyCommand, p)
	if err != nil {
		return time.Time{}, w.fail(ctx, err)
	}
	c := s.Replacement.Credential
	if recipient.Validate() != nil || recipient.Suppressed || recipient.User.ID != c.UserID || recipient.User.Version != s.Replacement.ExpectedUserVersion || recipient.UserAuthorityVersion != s.UserAuthorityVersion || recipient.IdentifierAuthorityVersion != s.IdentifierAuthorityVersion || recipient.CredentialAuthorityVersion != s.Replacement.ExpectedAuthorityVersion {
		return time.Time{}, w.fail(ctx, identity.ForbiddenError{})
	}
	if err := w.RequireRecipient(ctx, owner, recipient); err != nil {
		return time.Time{}, err
	}
	b.UserID = c.UserID
	a := CredentialAdmission{Credential: c, UserAuthorityVersion: s.UserAuthorityVersion, IdentifierAuthorityVersion: s.IdentifierAuthorityVersion, CredentialAuthorityVersion: s.Replacement.ExpectedAuthorityVersion}
	now, err := w.requireCredentialLockProfile(ctx, b, a, false, s.Replacement.ExpectedUserVersion, true, s.Generation)
	if err != nil {
		return time.Time{}, err
	}
	if now.Before(s.IssuedAt) || !now.Before(s.ExpiresAt) {
		return time.Time{}, w.fail(ctx, identity.ForbiddenError{})
	}
	w.state.passwordRequiredChange = &passwordRequiredChangeAdmission{owner: owner, intent: s}
	return now, nil
}

func requiredPasswordChangeIssuanceSubject(w Work, payload capability.Payload) (identity.UserID, error) {
	s := w.state.passwordRequiredChange
	if s == nil || !w.state.featureApplying || !sameParticipant(w.state.featureInvocation, s.owner) || w.state.featureApplyCommand == nil {
		return "", invalidWork()
	}
	p := w.state.execution.reservation.plan.snapshot()
	expected, err := validateRequiredPasswordChangeIssuance(s.owner, *w.state.featureApplyCommand, p)
	if err != nil || expected != s.intent {
		return "", invalidWork()
	}
	i := s.intent
	if payload.Version != 1 || payload.Operation != "identity.password.change" || payload.ID != string(i.ID) || payload.Resource != "password/required-changes/"+string(i.ID) || payload.CorrelationID != string(w.state.binding.CommandID) || payload.Caveats["password.profile"] != "identity-password-required-change-v1" || payload.Caveats["password.scope"] != hex.EncodeToString(i.ScopeDigest[:]) || len(payload.Caveats) != 14 || payload.IssuedAt != i.IssuedAt || payload.NotBefore != i.IssuedAt || payload.ExpiresAt != i.ExpiresAt {
		return "", invalidWork()
	}
	return i.Replacement.Credential.UserID, nil
}
