package postgres

import (
	"context"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

const (
	oauthAccountAccessTokenID      = "identity.account.access-token"
	oauthAccountAccessTokenSchema  = oauthAccountAccessTokenID + ".pg-v1"
	oauthAccountAccessTokenProfile = "identity-oauth-account-access-token-v1"
	oauthAccountAccessTokenAudit   = "identity.oauth.access_token_disclosed"
)

// OAuthAccountAccessTokenRegistration selects the native provider-account
// reader. Its immutable receipt names the same vault generation before and
// after the protected audit. Registration conveys no disclosure authority.
func OAuthAccountAccessTokenRegistration() FeatureRegistration {
	return FeatureRegistration{
		Operation: identity.FeatureOperation{Owner: "identity/oauth", OperationID: oauthAccountAccessTokenID,
			SchemaID: oauthAccountAccessTokenSchema, SchemaVersion: 1, SubjectRequirement: identity.FeatureSubjectUser,
			RecordRequirement: identity.FeatureRecordRequired, VersionPolicy: identity.FeatureVersionSequentialOrUnchanged},
		Contributor: ContributorDescriptor{Owner: "identity/oauth/postgres", ContractID: "identity.oauth.provider-access-token", Version: 1},
	}
}

func oauthAccountAccessTokenClaimed(operation, schema string) bool {
	return operation == oauthAccountAccessTokenID || schema == oauthAccountAccessTokenSchema
}

func oauthAccountAccessTokenSelected(f *FeatureRegistration) bool {
	return f != nil && *f == OAuthAccountAccessTokenRegistration()
}

func validOAuthAccountAccessTokenBinding(b identity.CommandBinding) bool {
	if b.ValidateFor(OAuthAccountAccessTokenRegistration().Operation) != nil ||
		b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(b.UserID) {
		return false
	}
	_, err := identity.ParseAccountID(b.RecordID)
	return err == nil
}

func validOAuthAccountAccessTokenPlan(b identity.CommandBinding, p CommandPlan) bool {
	if !validOAuthAccountAccessTokenBinding(b) || !oauthAccountAccessTokenSelected(p.Feature) ||
		p.OAuthAccountAccessTokenGeneration == 0 || p.SubjectType != "account" || len(p.Audits) != 1 || len(p.Contributors) != 3 {
		return false
	}
	if p.Lifecycle != nil || p.Delivery != nil || p.Capability != nil || p.CapabilityIssuance != nil || p.AccountLinkState != nil ||
		p.SSOBreakGlassPolicyVersion != 0 || p.SSOBreakGlassConsumption != nil || p.PrivacyExportDownloadGeneration != 0 ||
		p.PrivacyExportCancellationVersion != 0 || p.SCIMReconcileDryRunVersion != 0 || p.SCIMBulkDenial != 0 ||
		p.SCIMUserUpdate != nil || p.APIKeyVerification != nil || p.OrganizationInvitationOrigin != nil || p.MFACompletion != nil ||
		p.MFAContinuation != nil || p.MagicLinkRegistration != nil || p.PasskeyRegistration != nil || p.IdentifierAdmission != nil ||
		p.OTP != nil || p.RiskEvidence != nil || p.CaptchaEvidence != nil || p.CommandCounters != nil || p.CaptchaReplayReservation ||
		p.SignupAcceptance || p.SignupCaptchaRequired || p.MagicLinkRequestAcceptance || p.PhoneSignupRequestAcceptance {
		return false
	}
	a := p.Audits[0]
	digest := securityAuditScopeDigest(b, &p.Feature.Operation, p.SubjectType, b.RecordID, audit.ActorHuman, "identity-feature-audit-binding-v1")
	if a.EventType != oauthAccountAccessTokenAudit || a.EventIndex != 0 || !a.Required || a.RetentionClass != "protected" || a.BindingDigest != digest {
		return false
	}
	var domain, auditor, owner bool
	for _, contributor := range p.Contributors {
		switch contributor {
		case ContributorDescriptor{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1}:
			domain = true
		case ContributorDescriptor{Owner: "audit/postgres", ContractID: "identity.security_audit", Version: 1}:
			auditor = true
		case p.Feature.Contributor:
			owner = true
		}
	}
	return domain && auditor && owner
}

type oauthAccountAccessTokenCommand struct {
	accountVersion uint64
	linkVersion    uint64
	vaultVersion   uint64
}

func parseOAuthAccountAccessTokenCommand(command identity.Command) (oauthAccountAccessTokenCommand, bool) {
	spec, ok := command.Feature()
	var result oauthAccountAccessTokenCommand
	if !ok || spec.Operation != OAuthAccountAccessTokenRegistration().Operation ||
		!validOAuthAccountAccessTokenBinding(spec.Binding) || len(spec.Fields) != 5 {
		return result, false
	}
	var storedOnly, scopesBound bool
	for _, field := range spec.Fields {
		v := field.Value
		switch field.Name {
		case "account-version":
			if v.Kind == identity.FeatureUint64 {
				result.accountVersion = v.Uint64
			}
		case "social-link-version":
			if v.Kind == identity.FeatureUint64 {
				result.linkVersion = v.Uint64
			}
		case "vault-generation":
			if v.Kind == identity.FeatureUint64 {
				result.vaultVersion = v.Uint64
			}
		case "refresh-policy":
			storedOnly = v.Kind == identity.FeatureText && v.Text == "stored-only"
		case "scope-digest":
			scopesBound = v.Kind == identity.FeatureBytes && len(v.Bytes) == 32 && [32]byte(v.Bytes) != ([32]byte{})
		}
	}
	return result, result.accountVersion > 0 && result.linkVersion > 0 && result.vaultVersion > 0 && storedOnly && scopesBound
}

// RequireOAuthAccountAccessToken observes the exact current provider-account
// version for this registered command during Apply and again at final Work.
// The native participant separately verifies fresh local session and CSRF,
// current policy, and the original authenticated vault generation before
// disclosure. This method does not receive or return tokens.
func (w Work) RequireOAuthAccountAccessToken(ctx context.Context, owner FeatureExecutionContributor, command identity.Command, expected ProviderAccountAdmission) (time.Time, error) {
	if err := w.RequireFeatureExecutionCommand(ctx, owner, command); err != nil {
		return time.Time{}, err
	}
	if w.state.execution == nil || w.state.execution.reservation == nil || w.state.execution.reservation.plan == nil {
		return time.Time{}, w.fail(ctx, invalidWork())
	}
	plan := w.state.execution.reservation.plan
	bound, ok := parseOAuthAccountAccessTokenCommand(command)
	if !ok || !oauthAccountAccessTokenSelected(plan.feature) || bound.vaultVersion != plan.oauthAccountAccessTokenGeneration ||
		bound.accountVersion != expected.Account.Version || bound.linkVersion != expected.SocialLinkVersion ||
		plan.binding.RecordID != string(expected.Account.ID) || expected.Credential.Credential.Owner != "identity/oauth" {
		return time.Time{}, w.fail(ctx, invalidWork())
	}
	checkedAt, err := w.requireActiveProviderAccount(ctx, plan.binding, expected)
	if err != nil {
		return time.Time{}, err
	}
	if w.state.featureApplying {
		w.state.oauthAccessTokenApplyChecked = true
	} else {
		w.state.oauthAccessTokenCommitChecked = true
	}
	return checkedAt, nil
}
