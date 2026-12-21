package postgres

import (
	"crypto/sha256"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthproxy "github.com/faustbrian/go-identity/oauth/proxy"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

func TestProxyPreviewUnlinkOriginalSurvivesProviderReplacementOrRemoval(t *testing.T) {
	crypto, production, original := proxyBindingFixture(t)
	issued := production.IssuedAt.Truncate(time.Second)
	original.Evidence.ProviderVersion = 1
	original.Evidence.IssuedAt, original.Evidence.ExpiresAt = issued, issued.Add(5*time.Minute)
	l := proxyPreviewBindingLocator{Tenant: production.Tenant, Flow: production.Transaction, OriginCommand: production.OriginCommand,
		CallbackCommand: production.CallbackCommand, IssuedAt: issued, ExpiresAt: issued.Add(3 * time.Minute)}
	input := proxyPreviewBinding{Evidence: original.Evidence, PreAuthDigest: sha256.Sum256([]byte("original preview browser")), GlobalVersion: 23, TenantVersion: 29}
	wire, _, err := sealProxyPreviewBinding(t.Context(), crypto, "binding-v1", l, input)
	if err != nil {
		t.Fatal(err)
	}
	retained, _, err := openProxyPreviewBinding(t.Context(), crypto, l, wire)
	if err != nil {
		t.Fatal("original encrypted v1 binding did not authenticate", err)
	}
	b := retained.Evidence
	c := ProxyPreviewConfig{TenantID: b.TenantID, ProductionDeployment: b.ProductionDeployment,
		Target: oauthproxy.PreviewTarget{Deployment: b.PreviewDeployment, Origin: b.PreviewOrigin, Redirect: b.PreviewRedirect, Recipient: b.Recipient}}
	v1 := verifierProfile()
	v1.ID, v1.Version, v1.Issuer, v1.ClientID = b.ProviderID, b.ProviderVersion, b.Issuer, b.ClientID
	v1.AuthorizationEndpoint, v1.TokenEndpoint = v1.Issuer+"/authorize", v1.Issuer+"/token"
	v1.ClientAuthentication, v1.Scopes, v1.Algorithms = oauth.PublicClient, []string{"openid"}, []string{"ES256"}
	v1.Timeout, v1.ClockSkew = time.Second, time.Minute
	v1.MaxResponseBytes, v1.MaxTokenBytes, v1.MaxCodeBytes = 65536, 16384, 4096
	if err := v1.ValidateQueryCallback(); err != nil {
		t.Fatal("original provider fixture is invalid", err)
	}
	v2 := v1
	v2.Version, v2.Issuer, v2.ClientID = 2, "https://replacement.example", "replacement-client"
	for name, profiles := range map[string]map[string]oauth.ProviderProfile{
		"original v1": {v1.ID: v1}, "replacement v2": {v2.ID: v2}, "original removed": {},
	} {
		t.Run(name, func(t *testing.T) {
			owner := &ProxyPreviewService{config: c, signin: &SigninCompletionService{start: &SigninService{profiles: profiles}}}
			if !owner.matchesUnlinkedPreviewOriginal(b) {
				t.Fatal("historical original was rejected by the reconstructed provider registry")
			}
		})
	}
	for name, change := range map[string]func(*ProxyPreviewConfig){
		"tenant":                func(c *ProxyPreviewConfig) { c.TenantID = "other" },
		"production deployment": func(c *ProxyPreviewConfig) { c.ProductionDeployment = "other" },
		"preview deployment":    func(c *ProxyPreviewConfig) { c.Target.Deployment = "other" },
		"preview origin":        func(c *ProxyPreviewConfig) { c.Target.Origin = "https://other.example" },
		"preview redirect":      func(c *ProxyPreviewConfig) { c.Target.Redirect = "https://preview.example/other" },
		"recipient":             func(c *ProxyPreviewConfig) { c.Target.Recipient = "other" },
	} {
		t.Run(name, func(t *testing.T) {
			other := c
			change(&other)
			owner := &ProxyPreviewService{config: other, signin: &SigninCompletionService{start: &SigninService{profiles: map[string]oauth.ProviderProfile{v1.ID: v1}}}}
			if owner.matchesUnlinkedPreviewOriginal(b) {
				t.Fatal("historical original crossed deployment or preview targeting")
			}
		})
	}
}

func TestProxyPreviewUnlinkAssociationRequiresOriginalAccountAndLinkGeneration(t *testing.T) {
	a := proxyPreviewAssociation{tenant: "tenant-a", user: "user-a", account: "account-a", accountVersion: 3, linkVersion: 7, generation: 2}
	s := unlinkRevocationScope{TenantID: a.tenant, UserID: a.user, AccountID: a.account, BeforeVersion: 3, AfterVersion: 4}
	r := identity.AccountUnlinkReceipt{AccountID: a.account, ExpectedAccountVersion: 3, ExpectedSocialLinkVersion: 7, TombstoneVersion: 4, SocialLinkVersion: 8}
	if !proxyPreviewUnlinkAssociationMatches(a, s, r) {
		t.Fatal("exact original association was not selected for unlink retirement")
	}
	for name, change := range map[string]func(*proxyPreviewAssociation){
		"tenant":                     func(a *proxyPreviewAssociation) { a.tenant = "other" },
		"user":                       func(a *proxyPreviewAssociation) { a.user = "other" },
		"account":                    func(a *proxyPreviewAssociation) { a.account = "other" },
		"account generation":         func(a *proxyPreviewAssociation) { a.accountVersion++ },
		"link generation":            func(a *proxyPreviewAssociation) { a.linkVersion++ },
		"unacknowledged preparation": func(a *proxyPreviewAssociation) { a.generation = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			other := a
			change(&other)
			if proxyPreviewUnlinkAssociationMatches(other, s, r) {
				t.Fatal("unrelated account/generation selected")
			}
		})
	}
}

func TestProxyPreviewUnlinkRetirementDeniesOrdinaryAndAbsentOwnersBeforeSourceRead(t *testing.T) {
	for _, owner := range []*ProxyPreviewService{nil, {}, {signin: &SigninCompletionService{start: &SigninService{}}}} {
		result, err := owner.RetireUnlinkedAccountOrigin(t.Context(), outbox.Envelope{}, ProxyPreviewUnlinkRetirementRequest{})
		if err == nil || result != (identity.CommandResult{}) {
			t.Fatal("an absent or ordinary preview owner reached unlink retirement")
		}
	}
}
