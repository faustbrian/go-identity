//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const referenceEnterpriseOAuth2JITMailbox = "oauth2-first-login@enterprise.example"
const referenceEnterpriseOAuth2JITSubject = "reference-enterprise-oauth2-jit-subject"

func TestReferencePostgresEnterpriseOAuth2JITJourney(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, organization: true, enterpriseOAuth2: true, enterpriseOAuth2JIT: true,
	})
}

func proveReferenceEnterpriseOAuth2JITUpgrade(t *testing.T, ctx context.Context, client *http.Client, origin string, c *reference.StoreConfiguration,
	deps reference.ReferenceDependencies, serverConfig reference.ReferenceConfig, existing enterpriseProvisioned, workers []deliverypg.WorkerConfig,
	owners []reference.ModuleID, provider *referenceEnterpriseIssuer, activate func(*reference.Server)) {
	t.Helper()
	legacy := readReferenceEnterpriseJITLegacyState(t, ctx, deps, existing)
	domain := c.PasswordSignup.Native.RegistrationDomain
	c.EnterpriseOAuth2.JIT = &reference.EnterpriseOAuth2JITConfiguration{Address: c.PasswordSignup.Native.Address, PolicyVersion: 1,
		Directory: kernel.SSOOAuth2JITDomainConfig{ComparisonProfile: domain.ComparisonProfile,
			CurrentIdentifierKeyVersion: domain.CurrentIdentifierKeyVersion, RetainedIdentifierKeys: domain.RetainedIdentifierKeys}}
	provider.mux.Lock()
	provider.assertedClaims = map[string]any{"sub": referenceEnterpriseOAuth2JITSubject, "work_mail": referenceEnterpriseOAuth2JITMailbox,
		"verified_work_mail": true, "email": "unselected@other.example", "email_verified": true}
	provider.mux.Unlock()
	t.Log("OAuth2 JIT fixture stage: selected first-login upgrade")
	upgraded, features := selectProvisionedEnterprise(t, ctx, *c, deps, serverConfig, existing, workers, func(stores reference.StoreSet) {
		request := applyRequest(t, ctx, stores, owners)
		request.CommandID, request.IdempotencyKey = "migration_command_0002", enterpriseKey(t, "enterprise-oauth2-jit-migration")
		if len(request.Plan.Steps) == 0 {
			t.Fatal("OAuth2 JIT omitted its required native provenance migration suffix")
		}
		for _, step := range request.Plan.Steps {
			if step.Owner != "identity/postgres" && step.Owner != "identity/mfa/postgres" {
				t.Fatal("OAuth2 JIT changed an unrelated installed migration owner", step.Owner)
			}
		}
		result, err := stores.ReferenceMigrationApply(ctx, request)
		if err != nil || result.Result.State() != reference.MigrationApplied {
			t.Fatal("OAuth2 JIT upgrade did not retain the populated linked-only prefix", err)
		}
		replay, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: owners})
		if err != nil || len(replay.Plan.Steps) != 0 {
			t.Fatal("OAuth2 JIT did not recognize exact installed history after application", err)
		}
	})
	activate(upgraded)
	if readReferenceEnterpriseJITLegacyState(t, ctx, deps, existing) != legacy {
		t.Fatal("OAuth2 JIT migration rewrote existing linked identity/member/factor authority")
	}
	before := readReferenceEnterpriseJITCounts(t, ctx, deps, existing)
	prospective := existing
	prospective.user = ""
	var created identity.UserID
	proveReferenceEnterpriseOIDCCookieJourney(t, ctx, client, origin, features, provider, prospective, func(user identity.UserID) {
		created = user
		if user == "" || user == existing.user {
			t.Fatal("OAuth2 first login reused preexisting owner instead of a new ordinary member")
		}
		assertReferenceEnterpriseOAuth2JITGraph(t, ctx, deps, *c, existing, user)
	}, nil)
	expected := before
	expected.users++
	expected.identifiers++
	expected.accounts++
	expected.credentials++
	expected.associations++
	expected.memberships++
	expected.factors++
	expected.authorities += 2
	expected.sessions++
	expected.families++
	expected.issuances++
	expected.tokens++
	expected.version++
	expected.members++
	if created == "" || readReferenceEnterpriseJITCounts(t, ctx, deps, existing) != expected {
		t.Fatal("OAuth2 first login/replay/denial did not conserve the exact ordinary-member graph")
	}

	// Retain the installed histories while disabling provisioning. Existing
	// linked login still works; a fresh verified subject/mailbox must not create.
	c.EnterpriseOAuth2.JIT, c.EnterpriseOAuth2.RetainJITHistory = nil, true
	provider.mux.Lock()
	provider.assertedClaims = map[string]any{"sub": enterpriseProviderSubject, "work_mail": "retained-unlinked@enterprise.example", "verified_work_mail": true}
	provider.mux.Unlock()
	t.Log("OAuth2 JIT fixture stage: retained-only restart")
	retained, linkedFeatures := selectProvisionedEnterprise(t, ctx, *c, deps, serverConfig, existing, workers, nil)
	activate(retained)
	beforeRetained := readReferenceEnterpriseJITCounts(t, ctx, deps, existing)
	proveReferenceEnterpriseOIDCJourney(t, ctx, client, origin, linkedFeatures, provider, existing)
	afterRetained := readReferenceEnterpriseJITCounts(t, ctx, deps, existing)
	beforeRetained.sessions++
	beforeRetained.families++
	beforeRetained.issuances++
	beforeRetained.tokens++
	if afterRetained != beforeRetained {
		t.Fatalf("retained-only OAuth2 history selected provisioning or changed identity/member authority: got=%+v want=%+v", afterRetained, beforeRetained)
	}
}

func assertReferenceEnterpriseOAuth2JITGraph(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies, c reference.StoreConfiguration, selected enterpriseProvisioned, user identity.UserID) {
	t.Helper()
	parsed, err := c.EnterpriseOAuth2.JIT.Address.Parse(email.AddressInput(referenceEnterpriseOAuth2JITMailbox))
	if err != nil {
		t.Fatal(err)
	}
	canonical := parsed.Canonical().Record()
	namespace, err := organizationpg.OrganizationAuthorityScope(otpTenant, selected.organization, user)
	if err != nil {
		t.Fatal(err)
	}
	providerNamespace, err := ssopg.SSOOAuth2AccountProviderNamespace(selected.organization, selected.provider)
	if err != nil {
		t.Fatal(err)
	}
	var exactUser, exactMailbox, exactAccount, exactMember, exactFactor, exactAuthorities, exactVault bool
	err = deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT
EXISTS(SELECT 1 FROM identity.users WHERE tenant_id=$1::text AND user_id=$2::text AND status='active' AND version=1 AND authority_version=1 AND identifier_version=1 AND credential_version=1),
EXISTS(SELECT 1 FROM identity.identifiers WHERE tenant_id=$1::text AND user_id=$2::text AND kind='email' AND canonical_value=$3::text AND display_value=$4::text
 AND verified AND NOT is_primary AND verification_state=2 AND version=1 AND verification_version=1 AND verified_at IS NOT NULL AND normalization_profile=$5::text AND normalization_version=$6::numeric),
EXISTS(SELECT 1 FROM identity.accounts a JOIN identity.account_credentials c USING(tenant_id,user_id,account_id)
 JOIN identity.credential_references r USING(tenant_id,user_id,credential_id)
 WHERE a.tenant_id=$1::text AND a.user_id=$2::text AND a.subject=$7::text AND a.provider=$11::text AND a.issuer=$12::text AND a.linked AND a.version=1 AND a.social_link_version=1
 AND r.kind=3 AND r.owner='sso' AND r.enabled AND r.version=1),
EXISTS(SELECT 1 FROM organization.memberships WHERE tenant_id=$1::text AND user_id=$2::text AND organization_id=$8::text AND role='member' AND state='active' AND version=1 AND authorization_version=1),
EXISTS(SELECT 1 FROM identity_mfa.factor_authorities f JOIN identity.commands j ON j.tenant_id=f.tenant_id AND j.command_id=f.initialized_command_id
 WHERE f.tenant_id=$1::text AND f.user_id=$2::text AND f.version=1 AND f.active_factors=0 AND f.initialized_purpose IS NULL AND f.sso_oidc_initialized_purpose IS NULL
 AND f.sso_oauth2_initialized_purpose='identity.sso.oauth-callback' AND j.purpose='identity.sso.oauth-callback' AND j.state='committed'),
(SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id=$1::text AND subject_id=$2::text AND policy_namespace IN ($9::text,$10::text) AND version=1)=2,
EXISTS(SELECT 1 FROM sso_providers.provider_login_token_sets v JOIN identity.accounts a USING(tenant_id,user_id,account_id)
 WHERE v.tenant_id=$1::text AND v.user_id=$2::text AND a.subject=$7::text AND octet_length(v.token_ciphertext)>0)`,
		otpTenant, string(user), canonical.Value, parsed.Display(), string(canonical.ProfileID), canonical.ProfileVersion,
		referenceEnterpriseOAuth2JITSubject, string(selected.organization), c.EnterpriseOAuth2.Completion.PolicyNamespace, namespace.PolicyNamespace,
		providerNamespace, c.EnterpriseOAuth2.Exchange.Profile.Issuer).
		Scan(&exactUser, &exactMailbox, &exactAccount, &exactMember, &exactFactor, &exactAuthorities, &exactVault)
	if err != nil || !exactUser || !exactMailbox || !exactAccount || !exactMember || !exactFactor || !exactAuthorities || !exactVault {
		t.Fatalf("OAuth2 first-login graph mismatch: user=%t mailbox=%t account=%t member=%t factor=%t authority=%t vault=%t: %v",
			exactUser, exactMailbox, exactAccount, exactMember, exactFactor, exactAuthorities, exactVault, err)
	}
}
