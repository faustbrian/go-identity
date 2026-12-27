package reference

import (
	"context"
	"fmt"
	"time"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauth "github.com/faustbrian/go-oauth-server"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

// OAuthDynamicRegistrationConfiguration selects startup-only RFC 7591 for an
// existing public-aware issuer. InitialAccessToken is the deployment's original
// native bootstrap credential. Composition never provisions or renews it.
// Route selection is independent: omit HTTPOAuthPublicOIDC for native-only use.
// A disabled selection must not supply a token or a native registration policy.
type OAuthDynamicRegistrationConfiguration struct {
	Enabled            bool
	InitialAccessToken string
}

func (OAuthDynamicRegistrationConfiguration) Format(w fmt.State, _ rune) {
	_, _ = w.Write([]byte("reference.OAuthDynamicRegistrationConfiguration(redacted)"))
}

func (OAuthDynamicRegistrationConfiguration) MarshalJSON() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

func (OAuthDynamicRegistrationConfiguration) MarshalText() ([]byte, error) {
	return nil, oauth.ErrInvalidRequest
}

// ComposeStoresWithOAuthDynamicRegistration selects exactly the existing
// native registration policy and its original startup token. Install the
// selected histories and provision matching unexpired custody through the
// PostgreSQL owner before initialization. With HTTP disabled this constructs
// no registration route. Neither mode selects RFC 7592 management.
//
// Its organization deletion manifest is OrganizationDeletionManifestFor(c,
// OrganizationDeletionOAuthServer).
func ComposeStoresWithOAuthDynamicRegistration(c StoreConfiguration, d ReferenceDependencies, selection OAuthDynamicRegistrationConfiguration) (StoreSet, error) {
	invalid := identity.InvalidInputError{Field: "reference_oauth_dynamic_registration"}
	if !selection.Enabled {
		if selection.InitialAccessToken != "" {
			return StoreSet{}, invalid
		}
		return ComposeStores(c, d)
	}
	if c.OAuthPublicOIDC == nil || c.OAuthConfidentialOIDC != nil || c.HTTPOAuthConfidentialOIDC != nil ||
		c.OAuthPublicOIDC.Protocol.ManagedClients == nil || c.OAuthPublicOIDC.Protocol.ManagedClients.DynamicRegistration == nil {
		return StoreSet{}, invalid
	}
	if _, err := oauth.ParseToken(selection.InitialAccessToken); err != nil {
		return StoreSet{}, invalid
	}
	return composeStores(c, d, nil, nil, 0, referenceWorkflowProfiles{oauthDynamicRegistration: &selection})
}

type oauthDynamicRegistrationState struct {
	owner     oauth.Owner
	check     func(context.Context) error
	bootstrap func(context.Context, time.Time) error
}

func (n *oauthDynamicRegistrationState) checkReadiness(ctx context.Context) error {
	if n == nil {
		return nil
	}
	if n.check == nil || n.check(ctx) != nil {
		return identity.UnavailableError{}
	}
	return nil
}

func oauthDynamicRegistrationMigrationHistory(ctx context.Context, base migrationHistory, schema string) (migrationHistory, error) {
	steps, err := (oauthpg.ClientRegistrationMigrationSource{Base: fixedMigrationSource(base.history),
		Schema: schema, Version: oauthDynamicRegistrationMigrationVersion}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	// Disabling the route must not check or remove past registration custody.
	// Keep the full public-issuer prefix in its original independent ledger.
	return migrationHistory{
		namespace: "identity_oauth_dynamic_registration",
		history:   steps[len(base.history):],
		owners:    map[migrations.Version]ModuleID{oauthDynamicRegistrationMigrationVersion: "oauth-server/postgres"},
		guards: []migrationGuard{{version: oauthDynamicRegistrationMigrationVersion, schema: schema,
			tables: []string{"initial_registration_tokens"},
			columns: []string{"initial_registration_tokens.digest", "initial_registration_tokens.policy_digest",
				"initial_registration_tokens.expires_at", "initial_registration_tokens.consumed_command"}}},
	}, nil
}
