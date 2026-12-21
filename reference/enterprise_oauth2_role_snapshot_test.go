package reference

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

type enterpriseOAuth2RoleSnapshotClock struct{ at time.Time }

func (c enterpriseOAuth2RoleSnapshotClock) Now() time.Time { return c.at }

func enterpriseOAuth2RoleSnapshotAdapterFixture(t *testing.T, selected bool) ssopg.OAuth2ProtocolAdapterConfig {
	t.Helper()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	redirect := url.URL{Scheme: "https", Host: "application.example", Path: "/sso/oauth2/callback"}
	remember, err := session.NewRememberPolicy(session.RememberPolicySpec{Choice: session.BrowserSession,
		AbsoluteTTL: time.Hour, IdleTTL: 30 * time.Minute, RefreshAfter: time.Minute, FreshFor: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	transaction, err := sso.NewLoginTransaction(sso.LoginTransaction{TenantID: "tenant", ID: "AQEBAQEBAQEBAQEBAQEBAQ",
		ProviderID: "provider", OrganizationID: "organization", Protocol: "oauth2", Callback: redirect,
		ExpiresAt: now.Add(time.Minute), ProviderVersion: 3, MappingVersion: 1, RememberPolicy: remember, CommandID: "AgICAgICAgICAgICAgICAg"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	proof := sso.IdentityProofPolicySpec{Version: 1, Issuer: "https://identity.example", SubjectKind: sso.OAuthSubjectString, EmailVerification: sso.OAuthEmailUnverified}
	if selected {
		proof.RoleSnapshot, err = sso.NewOAuthRoleSnapshotPolicy(sso.OAuthRoleSnapshotPolicySpec{
			EndpointContractID: "enterprise-complete-role-response-v1", SnapshotClaim: "role_snapshot_at", MaximumAge: 20 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	policy, err := sso.NewIdentityProofPolicy(proof)
	if err != nil {
		t.Fatal(err)
	}
	mapping, err := sso.NewAttributeMapping(sso.AttributeMappingSpec{Version: 1, SubjectClaim: "sub"})
	if err != nil {
		t.Fatal(err)
	}
	c := ssopg.OAuth2ProtocolAdapterConfig{Transaction: transaction, CredentialGeneration: 1, IdentityProof: policy, Mapping: mapping,
		Profile: oauth.OAuth2UserInfoProfile{Profile: oauth.ProviderProfile{ID: "configured-provider", Version: 3, Issuer: proof.Issuer,
			ClientID: "synthetic-client", AuthorizationEndpoint: proof.Issuer + "/authorize", TokenEndpoint: proof.Issuer + "/token",
			RedirectURI: redirect.String(), ClientAuthentication: oauth.ClientSecretPost, Scopes: []string{"identity"},
			ResponseMode: "query", PKCEMethod: "S256", StateBytes: 32, Timeout: time.Second, ClockSkew: time.Minute,
			MaxResponseBytes: 4096, MaxTokenBytes: 1024, MaxCodeBytes: 1024},
			Details: oauth.OAuth2UserInfoDetails{UserInfoEndpoint: proof.Issuer + "/identity", SubjectClaim: "sub",
				SubjectEncoding: oauth.OAuth2StringSubject, ProofLifetime: 10 * time.Second}},
		Authorization:       oauth.AuthorizationParameters{State: strings.Repeat("A", 43), PKCEChallenge: strings.Repeat("A", 43)},
		CapabilityExpiresAt: now.Add(30 * time.Second), Clock: enterpriseOAuth2RoleSnapshotClock{now},
		ObservedAt: now.Add(-time.Second), ValidUntil: now.Add(8 * time.Second),
		UseSecrets: func(context.Context, func([]byte, []byte) error) error {
			t.Fatal("offline adapter construction opened secret custody")
			return nil
		}, AcceptTokens: func(context.Context, ssopg.OAuth2ProtocolEvidence, oauth.TokenSet) (sso.TokenVersion, error) {
			t.Fatal("offline adapter construction executed a token operation")
			return sso.TokenVersion{}, nil
		}}
	if selected {
		c.RoleClaimNames = []string{"document_reader"}
	}
	return c
}

func TestEnterpriseOAuth2RoleSnapshotAdapterSelectsPublishedOwner(t *testing.T) {
	ordinary := enterpriseOAuth2RoleSnapshotAdapterFixture(t, false)
	if adapter, err := newEnterpriseOAuth2ProtocolAdapter(ordinary); err != nil || adapter == nil {
		t.Fatal("ordinary OAuth2 adapter construction changed", err)
	}
	selected := enterpriseOAuth2RoleSnapshotAdapterFixture(t, true)
	if adapter, err := newEnterpriseOAuth2ProtocolAdapter(selected); err != nil || adapter == nil {
		t.Fatal("selected native projection did not reach published snapshot constructor", err)
	}
	ordinary.RoleClaimNames = []string{"document_reader"}
	if _, err := newEnterpriseOAuth2ProtocolAdapter(ordinary); !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("role observations without explicit trusted snapshot policy were accepted", err)
	}
	selected.AcceptTokens = nil
	if adapter, err := newEnterpriseOAuth2ProtocolAdapter(selected); adapter != nil || !errors.Is(err, sso.ErrInvalidInput) {
		t.Fatal("selected adapter split original secret/token custody", err)
	}
}

func TestEnterpriseOAuth2RoleSnapshotAdapterPreservesSelectedStart(t *testing.T) {
	config := enterpriseOAuth2RoleSnapshotAdapterFixture(t, true)
	config.UseSecrets, config.AcceptTokens, config.RoleClaimNames = nil, nil, nil
	adapter, err := newEnterpriseOAuth2ProtocolAdapter(config)
	if err != nil || adapter == nil {
		t.Fatal("selected installed proof cannot compose original start without callback custody", err)
	}
	transaction := config.Transaction
	result, err := adapter.Start(t.Context(), sso.ProtocolStartCommand{Transaction: transaction,
		Provider: sso.Provider{ID: transaction.ProviderID, OrganizationID: string(transaction.OrganizationID), Protocol: "oauth2",
			Version: transaction.ProviderVersion, MappingVersion: transaction.MappingVersion, Enabled: true}})
	if err != nil || !result.ExpiresAt.Equal(config.CapabilityExpiresAt) || result.Redirect.Query().Get("state") != config.Authorization.State || result.Redirect.Query().Get("code_challenge") != config.Authorization.PKCEChallenge {
		t.Fatal("selected start changed the original native transaction/state/PKCE/deadline", err)
	}
}
