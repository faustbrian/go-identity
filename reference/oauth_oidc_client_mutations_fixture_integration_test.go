//go:build integration

package reference_test

import (
	"context"
	"testing"

	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func referenceClientMutationNativeObserver(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies) *oauthpg.Store {
	t.Helper()
	keys, ok := deps.EnvelopeKeys.(*keyring.Provider)
	if !ok || keys == nil || c.Session == nil {
		t.Fatal("native client observer requires the original fixture keyring and primary session")
	}
	public := c.OAuthPublicOIDC != nil
	p := c.OAuthConfidentialOIDC
	if public {
		selected := reference.OAuthConfidentialOIDCConfiguration(*c.OAuthPublicOIDC)
		p = &selected
	}
	if p == nil || p.Protocol.ManagedClients == nil || p.Counters.CommandCounters == nil {
		t.Fatal("native client observer requires the selected managed issuer and counters")
	}
	native := c.Session.Native
	native.Validation.Clock = native.Execution.Clock
	profile := sessionpg.SessionServiceConfig{
		Repository: native.Execution.Repository,
		Profile:    sessionpg.IdentifierAdmissionConfig(native.Execution.Profile),
		Validation: native.Validation,
	}
	counters := p.Counters
	var counterKeys []risk.CounterDigestKey
	// PostgreSQL-only composition retains the same counter keys in durable
	// admission after clearing the optional Velocity selection, as in M33.
	if c.DurableAdmission != nil {
		counterKeys = c.DurableAdmission.Keys
	} else {
		counterKeys = c.Velocity.Native.Keys
	}
	if len(counterKeys) == 0 {
		t.Fatal("native client observer requires the selected admission owner's counter keys")
	}
	counters.CommandCounters = &risk.CommandCounterPolicyConfig{Policy: counters.CommandCounters.Policy, Keys: counterKeys}
	policy := p.Protocol.ManagedClients
	updates := !public && policy.ConfidentialOIDCUpdates || public && policy.PublicOIDCUpdates
	config := oauthpg.Config{
		AccessSubjectSource: oauthpg.AccessSubjectProjected,
		Schema:              p.Schema, Protocol: p.Protocol, Session: profile, CSRFKeys: c.Session.CSRFKeys,
		TokenKeys: p.TokenKeys, ActiveTokenKeyVersion: p.ActiveTokenKeyVersion, IntentKey: p.IntentKey,
		ActiveEnvelopeKeyID: p.ActiveEnvelopeKeyID, Coordinator: p.Coordinator, RequestKeys: p.RequestKeys,
		PolicyID: p.PolicyID, Counters: counters, ConsentManagement: true,
		ClientSecretRotation: !public || updates, PublicClients: public, ClientMetadataUpdates: updates,
	}
	newStore := oauthpg.NewBearerUserInfoStore
	if public {
		newStore = oauthpg.NewPublicBearerUserInfoStore
	}
	store, err := newStore(deps.PostgreSQL, config, keys)
	if err != nil {
		t.Fatal("construct the genuine selected native client observer", err)
	}
	return store
}

func assertReferenceOAuthClientUpdateEffects(t *testing.T, ctx context.Context, f liveStores, id string, expected int, public bool) {
	t.Helper()
	var version, generation, state string
	var secretPresent, noPredecessor bool
	var effects, audits, events int
	err := f.pool.Raw().QueryRow(ctx, `SELECT
 version::text,secret_version::text,state,secret_digest IS NOT NULL,
 previous_secret_digest IS NULL AND previous_secret_version IS NULL AND previous_secret_expires_at IS NULL,
 (SELECT count(*) FROM oauth_store.effects WHERE tenant_id=$2 AND client_id=$1 AND operation_id='identity.oauth-server.client-update'),
 (SELECT count(*) FROM audit.records WHERE action='identity.oauth_server.update_client' AND outcome=1),
 (SELECT count(*) FROM public.outbox_messages WHERE topic='oauth_client.configuration_changed.v1')
 FROM oauth_store.managed_clients WHERE client_id=$1 AND tenant_id=$2`, id, string(otpTenant)).Scan(
		&version, &generation, &state, &secretPresent, &noPredecessor, &effects, &audits, &events,
	)
	if err != nil {
		t.Fatal("read exact local managed-client update effects", err)
	}
	wantVersion := "1"
	if expected == 1 {
		wantVersion = "2"
	}
	if expected < 0 || expected > 1 || version != wantVersion || generation != "1" || state != "active" || secretPresent == public || !noPredecessor || effects != expected || audits != expected || events != expected {
		t.Fatal("client replacement changed secret custody/generation or omitted/duplicated protected effects")
	}
}
