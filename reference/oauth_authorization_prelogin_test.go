package reference

import (
	"context"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestOAuthAuthorizationPreloginRequiresExplicitPublicIssuerAndInitializedOwner(t *testing.T) {
	for _, variant := range []string{"absent", "confidential", "both", "confidential transport"} {
		t.Run(variant, func(t *testing.T) {
			var c StoreConfiguration
			if variant == "confidential" || variant == "both" {
				c.OAuthConfidentialOIDC = &OAuthConfidentialOIDCConfiguration{}
			}
			if variant == "both" || variant == "confidential transport" {
				c.OAuthPublicOIDC = &OAuthPublicOIDCConfiguration{}
			}
			if variant == "confidential transport" {
				c.HTTPOAuthConfidentialOIDC = &HTTPOAuthConfidentialOIDCConfiguration{}
			}
			if _, err := ComposeStoresWithOAuthPublicOIDCPrelogin(c, ReferenceDependencies{}, oauthpg.AuthorizationPreloginConfig{}); err == nil {
				t.Fatal("foreign or absent issuer selected prelogin")
			}
		})
	}
	if service, err := (FeatureSet{}).OAuthAuthorizationPrelogin(); err == nil || service != nil {
		t.Fatal("unselected graph exposed a prelogin owner")
	}
	var zero OAuthAuthorizationPreloginService
	if out, err := zero.Begin(context.Background(), oauth.AuthorizationPreloginRequest{}); err == nil || out.Issuance.CommandID != "" {
		t.Fatal("zero Reference handle reached original flow issuance")
	}
	if out, err := zero.ClientGetPublicPrelogin(context.Background(), oauth.ClientGetPublicPreloginRequest{}); err == nil || out.ClientID != "" {
		t.Fatal("zero Reference handle disclosed client display")
	}
	if _, err := zero.Authorize(context.Background(), oauth.AuthorizationPreloginContinueRequest{}); err == nil {
		t.Fatal("zero Reference handle reached protected authorization")
	}
	for _, operation := range []string{"identity.oauth-server.authorize", "identity.oauth-server.token"} {
		if out, err := zero.RecoverAuthorization(context.Background(), oauthpg.RecoveryRequest{OperationID: operation}); err == nil || out.CommandID != "" {
			t.Fatal("zero Reference handle disclosed recovery or accepted another operation")
		}
	}
}

func TestOAuthAuthorizationPreloginHandlePreservesGraphLifetime(t *testing.T) {
	lifetime, cancel := context.WithCancel(t.Context())
	defer cancel()
	drained := make(chan struct{})
	close(drained)
	state := &storeState{lifetime: lifetime, cancel: cancel, drained: drained, tenants: map[string]*tenantRecovery{"selected": {}},
		features: &featureState{composed: true, timeout: time.Second, oauthConfidentialOIDC: &oauthConfidentialOIDCState{
			prelogin: &oauthAuthorizationPreloginState{service: &oauth.AuthorizationPreloginService{}, native: &oauthpg.Store{}},
		}}}
	owner, err := (FeatureSet{state: state}).OAuthAuthorizationPrelogin()
	if err != nil {
		t.Fatal("selected no-I/O handle unavailable", err)
	}
	deny := func(ctx context.Context, tenant identity.TenantID, expected error) {
		t.Helper()
		if _, err := owner.Begin(ctx, oauth.AuthorizationPreloginRequest{TenantID: tenant}); !errors.Is(err, expected) {
			t.Fatal("flow issuance crossed graph admission", err)
		}
		if _, err := owner.ClientGetPublicPrelogin(ctx, oauth.ClientGetPublicPreloginRequest{TenantID: tenant}); !errors.Is(err, expected) {
			t.Fatal("display crossed graph admission", err)
		}
		if _, err := owner.Authorize(ctx, oauth.AuthorizationPreloginContinueRequest{TenantID: tenant}); !errors.Is(err, expected) {
			t.Fatal("authorization crossed graph admission", err)
		}
		if _, err := owner.RecoverAuthorization(ctx, oauthpg.RecoveryRequest{TenantID: tenant, OperationID: "identity.oauth-server.authorize"}); !errors.Is(err, expected) {
			t.Fatal("recovery crossed graph admission", err)
		}
		if state.active != 0 {
			t.Fatal("denied call leaked graph admission")
		}
	}
	unavailable := identity.UnavailableError{}
	deny(t.Context(), "selected", unavailable)
	state.features.ready = true
	deny(t.Context(), "foreign", unavailable)
	cancelled, stop := context.WithCancel(t.Context())
	stop()
	deny(cancelled, "selected", context.Canceled)
	state.closed = true
	cancel()
	deny(t.Context(), "selected", unavailable)
	if selected, err := (FeatureSet{state: state}).OAuthAuthorizationPrelogin(); err == nil || selected != nil {
		t.Fatal("closed graph exposed selected handle")
	}
}
