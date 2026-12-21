//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/email"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

const referenceSAMLJITMailbox = "saml-first-login@enterprise.example"
const referenceSAMLJITSubject = "reference-saml-jit-subject"

type referenceSAMLJITFixture struct{}

func TestReferencePostgresEnterpriseSAMLJITJourney(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, organization: true,
		enterpriseSAML: true, enterpriseSAMLJIT: &referenceSAMLJITFixture{}})
}

func (*referenceSAMLJITFixture) configure(c *reference.StoreConfiguration) {
	domain := c.PasswordSignup.Native.RegistrationDomain
	c.EnterpriseSAML.JIT = &reference.EnterpriseSAMLJITConfiguration{Address: c.PasswordSignup.Native.Address, PolicyVersion: 1,
		Directory: kernel.SSOSAMLJITDomainConfig{ComparisonProfile: domain.ComparisonProfile,
			CurrentIdentifierKeyVersion: domain.CurrentIdentifierKeyVersion, RetainedIdentifierKeys: domain.RetainedIdentifierKeys}}
}

func (*referenceSAMLJITFixture) prove(t *testing.T, ctx context.Context, base *http.Client, origin string, c reference.StoreConfiguration,
	deps reference.ReferenceDependencies, selected enterpriseProvisioned, idp referenceSAMLIdPFixture, features reference.FeatureSet,
	reselect func(*reference.EnterpriseSAMLConfiguration) reference.FeatureSet) {
	t.Helper()
	policy := c.HTTPEnterpriseSAML
	path := "/saml2/" + string(selected.provider)
	acs := path + "/acs"
	type effects struct{ callbacks, replay, audits, events, initiations int }
	readEffects := func() effects {
		t.Helper()
		var out effects
		// Native start and callback deliberately share identity.sso.login.
		// newProviderLoginCallbackCommand binds callback CorrelationID to its
		// stored callback command, so initiation audits cannot inflate this cohort.
		if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.sso.saml-acs' AND state='committed'),
 (SELECT count(*) FROM sso_providers.saml_replay_members WHERE tenant_id=$1 AND provider_id=$2),
 (SELECT count(*) FROM audit.records a JOIN sso_providers.login_transactions l ON l.tenant_id=a.tenant_id AND l.callback_command_id=a.correlation_id
  WHERE a.tenant_id=$1 AND l.provider_id=$2 AND l.protocol='saml' AND a.action='identity.sso.login' AND a.outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND m.topic='session.created.v1'),
 (SELECT count(*) FROM audit.records a JOIN sso_providers.login_transactions l ON l.tenant_id=a.tenant_id AND l.start_command_id=a.correlation_id
  WHERE a.tenant_id=$1 AND l.provider_id=$2 AND l.protocol='saml' AND a.action='identity.sso.login' AND a.outcome=1)`, otpTenant, string(selected.provider)).
			Scan(&out.callbacks, &out.replay, &out.audits, &out.events, &out.initiations); err != nil {
			t.Fatal("read SAML JIT original callback effects", err)
		}
		return out
	}
	var occupied int
	if err := deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.accounts WHERE tenant_id=$1 AND subject=$2`, otpTenant, referenceSAMLJITSubject).Scan(&occupied); err != nil || occupied != 0 {
		t.Fatal("first login was pre-seeded instead of admitted by the actual SAML creator", occupied, err)
	}
	before := readReferenceEnterpriseJITCounts(t, ctx, deps, selected)
	initialEffects := readEffects()
	var created identity.UserID
	attempt := func(mode, subject, mailbox string, verified *bool, wantSuccess bool) {
		t.Helper()
		jar, err := cookiejar.New(nil)
		if err != nil {
			t.Fatal(err)
		}
		client := *base
		client.Jar = jar
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		do := func(method, route, body string) *http.Response {
			t.Helper()
			r, err := http.NewRequestWithContext(ctx, method, origin+route, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			if method == http.MethodGet && route == path+"/login" {
				r.Header.Set("Sec-Fetch-Site", "same-origin")
				r.Header.Set("Sec-Fetch-Mode", "navigate")
				r.Header.Set("Sec-Fetch-Dest", "document")
			}
			if method == http.MethodPost {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				r.Header.Set("Origin", string(policy.IdentityProviderOrigin))
			}
			out, err := client.Do(r)
			if err != nil {
				t.Fatal("SAML JIT browser request", mode, err)
			}
			t.Cleanup(func() { _ = out.Body.Close() })
			return out
		}
		start := do(http.MethodGet, path+"/login", "")
		_ = start.Body.Close()
		if start.StatusCode != http.StatusSeeOther || len(start.Cookies()) != 1 || start.Cookies()[0].Name != "__Secure-identity_frontchannel" || start.Cookies()[0].Path != acs {
			t.Fatal("selected SP JIT lost original browser start", mode, start.StatusCode)
		}
		correlation := start.Cookies()[0]
		request, entity, relay := originalReferenceSAMLRequest(t, start.Header.Get("Location"), origin+acs)
		if entity != origin+path+"/metadata" {
			t.Fatal("JIT changed original SP entity")
		}
		encoded := idp.signedPOSTResponse(t, referenceSAMLResponseInput{RequestID: request, Issuer: referenceSAMLIdPEntity,
			Audience: entity, ACS: origin + acs, NameID: subject, Now: time.Now().UTC(), ResponseID: "_jit_response_" + mode, AssertionID: "_jit_assertion_" + mode,
			JITMailbox: mailbox, JITVerified: verified})
		form := url.Values{"SAMLResponse": {encoded}, "RelayState": {relay}}.Encode()
		graph, effectsBefore := readReferenceEnterpriseJITCounts(t, ctx, deps, selected), readEffects()
		callback := do(http.MethodPost, acs, form)
		_ = callback.Body.Close()
		if !wantSuccess {
			if callback.StatusCode != http.StatusForbidden || len(callback.Cookies()) != 0 || callback.Header.Get("Location") != "" {
				t.Fatal("ineligible first login did not withhold normal session and CSRF", mode, callback.StatusCode)
			}
			if readReferenceEnterpriseJITCounts(t, ctx, deps, selected) != graph || readEffects() != effectsBefore {
				t.Fatal("denied first login changed identity/member/MFA/session/replay/success effects", mode)
			}
			return
		}
		if callback.StatusCode != http.StatusSeeOther || callback.Header.Get("Location") != policy.SuccessCallback || len(callback.Cookies()) != 3 {
			t.Fatal("verified first login did not deliver original normal browser session", mode, callback.StatusCode)
		}
		var credential *http.Cookie
		var csrf bool
		for _, cookie := range callback.Cookies() {
			if cookie.Name == correlation.Name {
				if cookie.Path != acs || cookie.MaxAge >= 0 {
					t.Fatal("JIT did not erase original frontchannel cookie")
				}
				continue
			}
			if !cookie.Secure || cookie.Path != "/" || cookie.SameSite != http.SameSiteLaxMode || cookie.Value == "" {
				t.Fatal("JIT relaxed normal cookie policy")
			}
			if cookie.HttpOnly {
				credential = cookie
			} else if cookie.Name == "__Host-identity_csrf" {
				csrf = true
			}
		}
		if credential == nil || !csrf {
			t.Fatal("JIT omitted separate normal bearer/CSRF cookies")
		}
		read := do(http.MethodGet, "/v1/session/get", "")
		var session sessionhttp.GetResponse
		err = json.NewDecoder(read.Body).Decode(&session)
		_ = read.Body.Close()
		if err != nil || read.StatusCode != http.StatusOK || !session.Authenticated || session.Session == nil || session.Principal == nil || session.Principal.UserID == "" || session.Principal.UserID == selected.user {
			t.Fatal("normal session route did not authenticate the newly provisioned SAML user", mode, read.StatusCode, err)
		}
		if created != "" && session.Principal.UserID != created {
			t.Fatal("retained linked mode replaced the original created user")
		}
		created = session.Principal.UserID
		member := selected
		member.user = created
		checkReferenceEnterpriseOrganization(t, ctx, features, credential.Value, session.Session.ID, "sso-saml", member)
		graph, effectsBefore = readReferenceEnterpriseJITCounts(t, ctx, deps, selected), readEffects()
		app, err := url.Parse(origin)
		if err != nil {
			t.Fatal(err)
		}
		jar.SetCookies(app, []*http.Cookie{correlation})
		replay := do(http.MethodPost, acs, form)
		_ = replay.Body.Close()
		if replay.StatusCode != http.StatusForbidden || replay.Header.Get("Location") != "" || len(replay.Cookies()) != 0 || readReferenceEnterpriseJITCounts(t, ctx, deps, selected) != graph || readEffects() != effectsBefore {
			t.Fatal("original SAML callback replay disclosed custody or repeated durable effects", mode, replay.StatusCode)
		}
	}
	yes, no := true, false
	attempt("false", referenceSAMLJITSubject, referenceSAMLJITMailbox, &no, false)
	attempt("absent", referenceSAMLJITSubject, referenceSAMLJITMailbox, nil, false)
	attempt("domain", referenceSAMLJITSubject, "first@other.example", &yes, false)
	attempt("first", referenceSAMLJITSubject, referenceSAMLJITMailbox, &yes, true)
	assertReferenceSAMLJITGraph(t, ctx, deps, c, selected, created)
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
	expected.version++
	expected.members++
	wantEffects := initialEffects
	wantEffects.callbacks++
	wantEffects.replay += 2
	wantEffects.audits++
	wantEffects.events++
	wantEffects.initiations += 4 // Three denied callbacks and the eligible callback each have one committed original start.
	graphAfter, effectsAfter := readReferenceEnterpriseJITCounts(t, ctx, deps, selected), readEffects()
	if graphAfter != expected {
		t.Errorf("SAML first-login graph conservation: got=%+v want=%+v", graphAfter, expected)
	}
	if effectsAfter != wantEffects {
		t.Errorf("SAML first-login original effects: got=%+v want=%+v", effectsAfter, wantEffects)
	}
	if t.Failed() {
		t.FailNow()
	}
	retained := *c.EnterpriseSAML
	retained.JIT, retained.RetainJITHistory = nil, true
	features = reselect(&retained)
	attempt("off", "unselected-saml-subject", "unselected@enterprise.example", &yes, false)
	attempt("linked", referenceSAMLJITSubject, referenceSAMLJITMailbox, &yes, true)
	expected.sessions++
	expected.families++
	expected.issuances++
	if got := readReferenceEnterpriseJITCounts(t, ctx, deps, selected); got != expected {
		t.Fatalf("retained-only graph conservation: got=%+v want=%+v", got, expected)
	}
}

func assertReferenceSAMLJITGraph(t *testing.T, ctx context.Context, deps reference.ReferenceDependencies, c reference.StoreConfiguration, selected enterpriseProvisioned, user identity.UserID) {
	t.Helper()
	mail, err := c.EnterpriseSAML.JIT.Address.Parse(email.AddressInput(referenceSAMLJITMailbox))
	if err != nil {
		t.Fatal(err)
	}
	canonical := mail.Canonical().Record()
	namespace, err := organizationpg.OrganizationAuthorityScope(otpTenant, selected.organization, user)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := ssopg.SSOSAMLAccountProviderNamespace(selected.organization, selected.provider)
	if err != nil {
		t.Fatal(err)
	}
	var exactUser, exactMail, exactAccount, exactMember, exactFactor, exactAuthorities bool
	err = deps.PostgreSQL.Raw().QueryRow(ctx, `SELECT
 EXISTS(SELECT 1 FROM identity.users WHERE tenant_id=$1::text AND user_id=$2::text AND status='active' AND version=1 AND authority_version=1 AND identifier_version=1 AND credential_version=1),
 EXISTS(SELECT 1 FROM identity.identifiers WHERE tenant_id=$1::text AND user_id=$2::text AND kind='email' AND canonical_value=$3::text AND display_value=$4::text AND verified AND NOT is_primary AND verification_state=2 AND version=1 AND verification_version=1 AND verified_at IS NOT NULL AND normalization_profile=$5::text AND normalization_version=$6::numeric),
 EXISTS(SELECT 1 FROM identity.accounts a JOIN identity.account_credentials c USING(tenant_id,user_id,account_id) JOIN identity.credential_references r USING(tenant_id,user_id,credential_id)
 WHERE a.tenant_id=$1::text AND a.user_id=$2::text AND a.subject=$7::text AND a.provider=$11::text AND a.issuer=$12::text AND a.linked AND a.version=1 AND a.social_link_version=1 AND r.kind=3 AND r.owner='sso' AND r.enabled AND r.version=1),
 EXISTS(SELECT 1 FROM organization.memberships WHERE tenant_id=$1::text AND user_id=$2::text AND organization_id=$8::text AND role='member' AND state='active' AND version=1 AND authorization_version=1),
 EXISTS(SELECT 1 FROM identity_mfa.factor_authorities f JOIN identity.commands j ON j.tenant_id=f.tenant_id AND j.command_id=f.initialized_command_id
 WHERE f.tenant_id=$1::text AND f.user_id=$2::text AND f.version=1 AND f.active_factors=0 AND f.initialized_purpose IS NULL AND f.sso_oidc_initialized_purpose IS NULL AND f.sso_oauth2_initialized_purpose IS NULL AND f.sso_saml_initialized_purpose='identity.sso.saml-acs' AND j.purpose='identity.sso.saml-acs' AND j.state='committed'),
 (SELECT count(*) FROM authorization_subject_authorities WHERE tenant_id=$1::text AND subject_id=$2::text AND policy_namespace IN ($9::text,$10::text) AND version=1)=2`,
		otpTenant, string(user), canonical.Value, mail.Display(), string(canonical.ProfileID), canonical.ProfileVersion, referenceSAMLJITSubject,
		string(selected.organization), c.EnterpriseSAML.Completion.PolicyNamespace, namespace.PolicyNamespace, provider, referenceSAMLIdPEntity).
		Scan(&exactUser, &exactMail, &exactAccount, &exactMember, &exactFactor, &exactAuthorities)
	if err != nil || !exactUser || !exactMail || !exactAccount || !exactMember || !exactFactor || !exactAuthorities {
		t.Fatalf("SAML JIT graph mismatch: user=%t mailbox=%t account=%t member=%t factor=%t authority=%t: %v", exactUser, exactMail, exactAccount, exactMember, exactFactor, exactAuthorities, err)
	}
}
