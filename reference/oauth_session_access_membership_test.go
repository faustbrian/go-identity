package reference

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestOAuthMembershipSessionAccessRetainsInstalledOrdinaryHistory(t *testing.T) {
	ordinary, err := oauthSessionAccessMigrationHistory(t.Context(), "oauth_private_store")
	if err != nil {
		t.Fatal(err)
	}
	membership, err := oauthSessionAccessMembershipMigrationHistory(t.Context(), "oauth_private_store")
	if err != nil || membership.namespace != ordinary.namespace || !slices.Equal(membership.history[:len(ordinary.history)], ordinary.history) {
		t.Fatal("membership changed the installed ordinary history", err)
	}
	plan, err := migrations.PlanUp(membership.history, oidcLogoutMigrationRecords(t, ordinary.history))
	if err != nil || len(plan.Steps()) != 1 || plan.Steps()[0].Migration().Version() != 5 {
		t.Fatal("membership did not append exactly the native sidecar", err)
	}
	if membership.project(oidcLogoutMigrationRecords(t, membership.history))["oauth-server/postgres"].Compatibility != MigrationCompatible {
		t.Fatal("native member history did not become compatible")
	}
}

func TestOAuthMembershipSessionAccessHandlesRequireSelectedLiveGraph(t *testing.T) {
	var unavailable identity.UnavailableError
	if _, err := (FeatureSet{}).OAuthMembershipSessionAccess(); !errors.As(err, &unavailable) {
		t.Fatal("empty graph exposed membership owner", err)
	}
	lifetime, cancel := context.WithCancel(context.Background())
	defer cancel()
	state := &storeState{durable: true, lifetime: lifetime, cancel: cancel, tenants: map[string]*tenantRecovery{"tenant": {}},
		features: &featureState{composed: true, ready: true, timeout: time.Second, oauthSessionAccess: &oauthSessionAccessState{}}}
	if _, err := (FeatureSet{state: state}).OAuthMembershipSessionAccess(); !errors.As(err, &unavailable) {
		t.Fatal("ordinary profile acquired member authority", err)
	}
	owner := OAuthMembershipSessionAccess{state: state}
	if _, err := owner.Prepare(t.Context(), oauthpg.SessionAccessProofRequest{}); !errors.As(err, &unavailable) {
		t.Fatal("unselected membership preparation reached a native owner", err)
	}
	if _, err := owner.SessionToken(t.Context(), oauthpg.SessionTokenRequest{}); !errors.As(err, &unavailable) {
		t.Fatal("unselected membership token reached a native owner", err)
	}
	if _, err := owner.Verify(t.Context(), oauth.ResourceVerifyRequest{}); !errors.As(err, &unavailable) {
		t.Fatal("unselected membership verification reached a native owner", err)
	}
	cancel()
	if _, err := owner.Verify(t.Context(), oauth.ResourceVerifyRequest{}); !errors.As(err, &unavailable) {
		t.Fatal("closed membership handle reached a native owner", err)
	}
}
