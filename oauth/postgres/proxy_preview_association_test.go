package postgres

import (
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func proxyAssociationCommand(t *testing.T) (proxyPreviewBindingLocator, identity.Command) {
	t.Helper()
	callback, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	origin, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	flow, err := identity.NewPreAuthTransactionID()
	if err != nil {
		t.Fatal(err)
	}
	l := proxyPreviewBindingLocator{Tenant: "tenant-a", Flow: flow, OriginCommand: origin, CallbackCommand: callback}
	account := kernel.ProviderAccountAdmission{
		Account:           identity.Account{TenantID: l.Tenant, UserID: "user-a", ID: "account-a", Provider: "configured-oidc", Issuer: "https://issuer.example", Subject: "provider-private-subject", Version: 3},
		SocialLinkVersion: 7,
		Credential:        kernel.CredentialAdmission{Credential: identity.CredentialRef{TenantID: l.Tenant, UserID: "user-a", ID: "credential-a", Kind: identity.CredentialProvider, Owner: "identity/oauth", Version: 2}, UserAuthorityVersion: 1, IdentifierAuthorityVersion: 1, CredentialAuthorityVersion: 1},
	}
	fields, err := kernel.OAuthSigninAccountFields(account)
	if err != nil {
		t.Fatal(err)
	}
	op := signinCallbackOperation()
	b := identity.CommandBinding{TenantID: l.Tenant, CommandID: callback, ActorID: "preview-service", ActorKind: authorization.SubjectServiceAccount, AnonymousFlowID: string(flow), CorrelationID: string(callback), OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "preview-policy", PolicyVersion: 1}
	c, err := identity.NewFeaturePreAuthCommand(identity.FeatureCommandSpec{Binding: b, Operation: op, Fields: fields}, auth.NewBearerCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	return l, c
}

func TestProxyPreviewAssociationRetainsOnlyExactResolvedGeneration(t *testing.T) {
	l, c := proxyAssociationCommand(t)
	a, err := proxyPreviewAssociationFromCommand(l, 11, c)
	if err != nil || a.tenant != l.Tenant || a.flow != l.Flow || a.origin != l.OriginCommand || a.callback != l.CallbackCommand || a.user != "user-a" || a.account != "account-a" || a.accountVersion != 3 || a.linkVersion != 7 || a.generation != 11 {
		t.Fatal("resolved callback lost its original opaque account/link association", err)
	}
	for name, change := range map[string]func(*proxyPreviewBindingLocator){
		"tenant":                  func(l *proxyPreviewBindingLocator) { l.Tenant = "tenant-b" },
		"flow":                    func(l *proxyPreviewBindingLocator) { l.Flow = "AAAAAAAAAAAAAAAAAAAAAA" },
		"callback":                func(l *proxyPreviewBindingLocator) { l.CallbackCommand = l.OriginCommand },
		"origin aliases callback": func(l *proxyPreviewBindingLocator) { l.OriginCommand = l.CallbackCommand },
	} {
		t.Run(name, func(t *testing.T) {
			other := l
			change(&other)
			if got, err := proxyPreviewAssociationFromCommand(other, 11, c); err == nil || got != (proxyPreviewAssociation{}) {
				t.Fatal("another original acquired a resolved account association")
			}
		})
	}
	if got, err := proxyPreviewAssociationFromCommand(l, 0, c); err == nil || got != (proxyPreviewAssociation{}) {
		t.Fatal("unacknowledged preparation acquired an association")
	}
}
