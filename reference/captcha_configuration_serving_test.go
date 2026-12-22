package reference

import (
	"bytes"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
)

// managedCaptchaServingFixture returns a signup profile serving verifier A,
// the policy that selects every route under test, and a managed site whose
// three verifiers differ only by hostname.
func managedCaptchaServingFixture(t *testing.T) (PasswordSignupCaptchaConfiguration, risk.Policy, ManagedCaptchaConfiguration) {
	t.Helper()
	policy, _ := routerPolicy(t)
	var err error
	for _, selectCaptcha := range []func(risk.Policy) (risk.Policy, error){
		risk.Policy.WithPasswordSignupCaptcha, risk.Policy.WithPasswordResetRequestCaptcha, risk.Policy.WithMagicLinkRequestCaptcha,
		risk.Policy.WithAnonymousSigninCaptcha, risk.Policy.WithPasswordSigninCaptcha,
	} {
		if policy, err = selectCaptcha(policy); err != nil {
			t.Fatal(err)
		}
	}
	replayKey, err := risk.NewCaptchaReplayKey(1, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	evidenceKey, err := risk.NewEvidenceKey(1, bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	signup := PasswordSignupCaptchaConfiguration{
		ConfigurationID: "signup", Schema: "captcha_store", CurrentEnvelopeKey: "fixture",
		EnvelopeKeys: map[string][]byte{"fixture": bytes.Repeat([]byte{4}, 32)},
		Replay: risk.CaptchaReplayPolicyConfig{
			Provider: "hcaptcha", Site: "selected-site", APIProfile: "siteverify/publisher_pro", ConfigurationVersion: "profile-v1",
			MaxTokenBytes: 1024, Keys: []risk.CaptchaReplayKey{replayKey},
		},
		Issuer: risk.CaptchaEvidenceIssuerConfig{
			API: "siteverify", Version: "2026-08-11", Tier: "publisher_pro", Hostnames: []string{"a.example.invalid"},
			Capabilities: risk.CaptchaCapabilities{Hostname: true, ChallengeTime: true}, Lifetime: time.Minute,
			ChallengeMaxAge: time.Minute, Timeout: time.Second, Keys: []risk.EvidenceKey{evidenceKey},
		},
	}
	custody := func(host string) risk.CaptchaEvidenceCustody {
		t.Helper()
		issuer := signup.Issuer
		issuer.Hostnames = []string{host}
		_, out, err := bindReferenceResetCaptcha(signup.Replay, issuer, policy)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	admission, err := policy.Admit("identity.password.signup")
	if err != nil {
		t.Fatal(err)
	}
	site := riskpg.CaptchaSiteAuthorityConfig{Schema: signup.Schema, SiteID: "BAQEBAQEBAQEBAQEBAQEBA", TenantID: "AgICAgICAgICAgICAgICAg", Provider: signup.Replay.Provider, Site: signup.Replay.Site, APIProfile: signup.Replay.APIProfile, ConfigurationVersion: signup.Replay.ConfigurationVersion, PolicyID: "captcha-policy", PolicyVersion: admission.PolicyVersion, AuthorityNamespace: "captcha-site-admin", MaximumDuration: time.Second}
	managed := ManagedCaptchaConfiguration{Site: site, Initial: custody("a.example.invalid"), Current: custody("b.example.invalid"), Next: custody("c.example.invalid"), EvidenceKeys: []risk.EvidenceKey{evidenceKey}}
	return signup, policy, managed
}

func servedCustody(t *testing.T, signup PasswordSignupCaptchaConfiguration, policy risk.Policy, host string) risk.CaptchaEvidenceCustody {
	t.Helper()
	issuer := signup.Issuer
	issuer.Hostnames = []string{host}
	_, out, err := bindReferenceResetCaptcha(signup.Replay, issuer, policy)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestManagedCaptchaServingSelectsOnlyAManagedVerifierInItsSchema(t *testing.T) {
	signup, policy, managed := managedCaptchaServingFixture(t)
	for _, host := range []string{"a.example.invalid", "b.example.invalid", "c.example.invalid"} {
		if change, err := managedCaptchaServing(managed, signup.Schema, servedCustody(t, signup, policy, host)); err != nil || change == nil {
			t.Fatal("managed verifier was not selected:", host, err)
		}
	}
	if change, err := managedCaptchaServing(managed, signup.Schema, servedCustody(t, signup, policy, "d.example.invalid")); err == nil || change != nil {
		t.Fatal("an unmanaged verifier was selected")
	}
	served := servedCustody(t, signup, policy, "a.example.invalid")
	for _, schema := range []string{"", "other_schema"} {
		if change, err := managedCaptchaServing(managed, schema, served); err == nil || change != nil {
			t.Fatalf("schema %q outside the managed site was accepted", schema)
		}
	}
}

func TestManagedCaptchaRefusedOnUnsupportedRoutes(t *testing.T) {
	signup, policy, managed := managedCaptchaServingFixture(t)
	// Controls: the same profiles compose without ManagedSite.
	if selected, err := PasswordResetCaptchaConfiguration(signup).compose(policy, nil); err != nil || selected.Repository == nil {
		t.Fatal("password reset control did not compose", err)
	}
	if selected, err := MagicLinkRequestCaptchaConfiguration(signup).compose(policy, nil); err != nil || selected == nil {
		t.Fatal("magic link control did not compose", err)
	}
	if selected, err := AnonymousSigninCaptchaConfiguration(signup).compose(policy, nil); err != nil || selected == nil {
		t.Fatal("anonymous signin control did not compose", err)
	}
	profile := signup
	profile.ManagedSite = &managed
	if selected, err := PasswordResetCaptchaConfiguration(profile).compose(policy, nil); err == nil || selected.Repository != nil {
		t.Fatal("password reset accepted ManagedSite")
	}
	if selected, err := MagicLinkRequestCaptchaConfiguration(profile).compose(policy, nil); err == nil || selected != nil {
		t.Fatal("magic link accepted ManagedSite")
	}
	if selected, err := AnonymousSigninCaptchaConfiguration(profile).compose(policy, nil); err == nil || selected != nil {
		t.Fatal("anonymous signin accepted ManagedSite")
	}
}

func TestManagedCaptchaSharedSchemaIsAllOrNone(t *testing.T) {
	signup, policy, managed := managedCaptchaServingFixture(t)
	managedSignup := signup
	managedSignup.ManagedSite = &managed
	admission, err := policy.Admit("identity.password.signin")
	if err != nil {
		t.Fatal(err)
	}
	served := servedCustody(t, signup, policy, "a.example.invalid")
	for name, pair := range map[string][2]PasswordSignupCaptchaConfiguration{
		"signup only": {managedSignup, signup},
		"route only":  {signup, managedSignup},
	} {
		t.Run(name, func(t *testing.T) {
			if PasswordResetCaptchaConfiguration(pair[1]).sharesStorageWith(pair[0], policy, served, admission.PolicyVersion) {
				t.Fatal("one-sided ManagedSite shared the evidence schema")
			}
			if managedSiteMatches(&pair[0], pair[1]) {
				t.Fatal("one-sided ManagedSite matched for OTP signin")
			}
		})
	}
	if !PasswordResetCaptchaConfiguration(managedSignup).sharesStorageWith(managedSignup, policy, served, admission.PolicyVersion) {
		t.Fatal("both routes selecting ManagedSite did not share storage")
	}
	if !managedSiteMatches(nil, managedSignup) || !managedSiteMatches(&managedSignup, managedSignup) || !managedSiteMatches(&signup, signup) {
		t.Fatal("consistent selections were refused")
	}
}
