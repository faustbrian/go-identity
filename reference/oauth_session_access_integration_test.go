//go:build integration

package reference_test

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	"github.com/faustbrian/go-capability/v2"
	"github.com/faustbrian/go-clock"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestReferencePostgresOAuthSessionAccessHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthSessionAccess: true})
}

type referenceSessionAccessPolicy struct{}

func (referenceSessionAccessPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if r.Tenant == otpTenant && c.PolicyRevision == 9 && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID != "" {
		own := r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(r.Subject.ID)
		admission := r.Resource.Type == "identity.request-admission" && string(r.Resource.ID) == string(r.Action)
		switch strings.TrimSuffix(string(r.Action), ".recover") {
		case "identity.oauth-server.authorize", "identity.oauth-server.continue", "identity.oauth-server.consent-list", "identity.oauth-server.consent-delete",
			"identity.oauth-server.session-token-prepare", "identity.oauth-server.session-token":
			if own || admission {
				return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
			}
		}
	}
	return (referenceRegistrationPolicy{}).Decide(ctx, c)
}

func configureReferenceOAuthSessionAccess(t *testing.T, c reference.StoreConfiguration, origin string) reference.OAuthSessionAccessConfiguration {
	t.Helper()
	const label = "reference-private-session"
	const resource = "https://resource.example"
	issuer, err := oauth.NewIssuer(origin)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := oauth.NewPlatformOwner(label)
	if err != nil {
		t.Fatal(err)
	}
	scopes, err := oauth.NewScopeCatalog([]string{"identity:read"})
	if err != nil {
		t.Fatal(err)
	}
	var token, intent, request, subject, digest, proofMaterial, proofReplay [32]byte
	for _, key := range []*[32]byte{&token, &intent, &request, &subject, &digest, &proofMaterial, &proofReplay} {
		if _, err := rand.Read(key[:]); err != nil {
			t.Fatal("private session fixture entropy unavailable")
		}
	}
	tokenKey, err := oauth.NewTokenDigestKey(1, token[:])
	clear(token[:])
	if err != nil {
		t.Fatal(err)
	}
	requestKeys, err := kernel.NewRequestKeyConfig(label, request, c.OTP.RequestKeys.Policy)
	clear(request[:])
	if err != nil {
		t.Fatal(err)
	}
	signing, err := oauth.NewSigningAuthority(clock.System{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	proofSigner, err := capability.NewHMACSHA256Signer(label, proofMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	proofVerifier, err := capability.NewHMACSHA256Verifier(proofMaterial[:])
	if err != nil {
		t.Fatal(err)
	}
	proofKeys, err := capability.NewKeySet([]capability.Key{{Issuer: origin, ID: label, Verifier: proofVerifier}})
	if err != nil {
		t.Fatal(err)
	}
	preparation := c.PasswordSignup.Preparation
	preparation.Deployment = label
	preparation.VerificationKeys = []issuerpg.PreparationVerificationKey{{ID: label, HMAC: proofMaterial[:]}}
	counters := c.PasswordSignup.Counters
	counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: registrationRiskPolicy(t, 9, false)}
	counters.EnforceLockouts = true
	return reference.OAuthSessionAccessConfiguration{AccessSubjectKey: [32]byte{0x5a, 0x21},
		Protocol: oauth.Config{AccessFormat: oauth.AccessFormatOpaque, Issuer: issuer, Environment: label, Resource: resource, Scopes: scopes,
			Clients: []oauth.Client{{ID: label, Owner: owner, Version: 1, AuthenticationMethod: "none", Public: true,
				Redirects: []string{referenceOIDCRedirect}, Scopes: scopes.Scopes(), Resource: resource}},
			Clock: clock.System{}, MaximumDuration: c.OTP.Timeout, CodeTTL: time.Minute, ContinuationTTL: time.Minute, AccessTTL: time.Minute, RefreshTTL: time.Hour},
		TenantID: otpTenant, Schema: "oauth_private_store", TokenKeys: []oauth.TokenDigestKey{tokenKey}, ActiveTokenKeyVersion: 1,
		IntentKey: intent, ActiveEnvelopeKeyID: "issue-envelope", Coordinator: c.PasswordSignup.Native.Coordinator,
		RequestKeys: requestKeys, PolicyID: label, Counters: counters,
		ProofIssuer: issuerpg.IssuerConfig{Crypto: capability.ServiceConfig{Issuer: origin, Signer: proofSigner, Resolver: proofKeys, Clock: time.Now, Limits: capability.DefaultLimits()},
			Audience: label, CurrentReplayKeyVersion: 1, RetainedReplayKeys: map[uint32][32]byte{1: proofReplay}, PreparationTimeout: time.Second},
		ProofPreparation: preparation, ProofLifetime: 40 * time.Second,
		Access: oauthpg.SessionAccessConfig{Signing: signing, Lifetime: 30 * time.Second, SubjectKey: subject,
			CurrentDigestVersion: 1, DigestKeys: map[uint32][32]byte{1: digest}}, EnableHTTP: true,
	}
}
