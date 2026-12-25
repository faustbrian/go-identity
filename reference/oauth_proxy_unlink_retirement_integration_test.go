//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

const referenceProxyUnlinkRetirementTest = "TestReferencePostgresOAuthProxyPreviewUnlinkRetirement"

// The existing Reference journey signs up, verifies, password-authenticates,
// links, completes two real proxy handoffs, then runs genuine password-authorized
// UnlinkService. Only the remote issuer is controlled; no unlink history is seeded.
func TestReferencePostgresOAuthProxyPreviewUnlinkRetirement(t *testing.T) {
	for _, replacement := range []string{"provider-v2", "original-provider-removed"} {
		t.Run(replacement, func(t *testing.T) { proveReferenceProxyUnlinkRetirementJourney(t, replacement) })
	}
}

func proveReferenceProxyUnlinkRetirementJourney(t *testing.T, replacement string) {
	t.Helper()
	var provider *referenceSocialOIDCIssuer
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialOIDC: true, socialOIDCLinkOnly: true, oauthProxyPreview: true, socialOIDCUnlink: "success",
		oauthProxyPreviewConsumer: func(t *testing.T, ctx context.Context, p *referenceOAuthProxyPreviewProof, c reference.StoreConfiguration, f reference.FeatureSet, server *httptest.Server, origin string, user identity.UserID) {
			provider = p.provider
			applyReferenceProxyMaintenanceSource(t, ctx, p.previewPool, oauthpg.ProxyPreviewAssociationMigrationSource{Schema: c.SocialOAuth.Schema, Version: 100})
			// The preview table carries the clock lead: enable retirement with
			// the lead retirement source.
			applyReferenceProxyMaintenanceSource(t, ctx, p.previewPool, oauthpg.ProxyPreviewLeadRetirementMigrationSource{Schema: c.SocialOAuth.Schema, Version: 101})
			p.prove(t, ctx, c, f, server.Client(), server.URL, origin, user)
			p.prove(t, ctx, c, f, server.Client(), server.URL, origin, user)
		},
		socialOIDCUnlinkConsumer: func(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, _ reference.FeatureSet, user identity.UserID) {
			reconstructed := reconstructReferenceProxyUnlinkGraph(t, ctx, c, d, workers, provider, replacement)
			proveReferenceProxyUnlinkRetirement(t, ctx, d, reconstructed, user, provider)
		},
	}, true)
}

func reconstructReferenceProxyUnlinkGraph(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, configs []deliverypg.WorkerConfig, issuer *referenceSocialOIDCIssuer, replacement string) reference.FeatureSet {
	t.Helper()
	profile := c.SocialOAuth.Providers[0].Profile()
	id := profile.ID
	if replacement == "original-provider-removed" {
		id = "replacement-oidc"
	}
	replacementIssuer := issuer.server.URL + "/replacement"
	provider, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: id, Version: 2, Issuer: replacementIssuer,
		AuthorizationEndpoint: replacementIssuer + "/authorize", TokenEndpoint: replacementIssuer + "/token",
		RedirectURI: profile.RedirectURI, ClientID: "replacement-social-client", ClientAuthentication: oauth.PublicClient,
		Scopes: profile.Scopes, Algorithms: profile.Algorithms, KeySet: issuer, HTTPClient: issuer.server.Client(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal("construct replacement without contacting its endpoints", err)
	}
	t.Cleanup(provider.Close)
	selected := *c.SocialOAuth
	selected.Providers = []oauth.Provider{provider}
	c.SocialOAuth = &selected
	stores, err := reference.ComposeStores(c, d)
	if err != nil {
		t.Fatal("reconstruct selected proxy retirement stores", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error("close reconstructed proxy retirement stores", err)
		}
	})
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, configs...)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize reconstructed proxy retirement graph", err)
	}
	return features
}

func proveReferenceProxyUnlinkRetirement(t *testing.T, ctx context.Context, d reference.ReferenceDependencies, f reference.FeatureSet, user identity.UserID, provider *referenceSocialOIDCIssuer) {
	t.Helper()
	var event outbox.Envelope
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT m.id,m.topic,m.payload,m.payload_version,m.metadata,m.ordering_key,m.idempotency_key,m.attempts,m.available_at,m.created_at
 FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id
 WHERE b.tenant_id=$1 AND m.topic='social_provider.unlinked.v1'`, otpTenant).Scan(&event.ID, &event.Topic, &event.Payload, &event.PayloadVersion, &event.Metadata, &event.OrderingKey, &event.IdempotencyKey, &event.Attempts, &event.AvailableAt, &event.CreatedAt); err != nil {
		t.Fatal("genuine unlink did not retain its original lifecycle envelope", err)
	}
	type target struct {
		flow   identity.PreAuthTransactionID
		origin []byte
	}
	var originals []target
	rows, err := d.PostgreSQL.Raw().Query(ctx, `SELECT flow_id,origin_command_id FROM identity_social.proxy_preview_account_associations WHERE tenant_id=$1 AND user_id=$2 ORDER BY flow_id`, otpTenant, user)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var v target
		if err := rows.Scan(&v.flow, &v.origin); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		originals = append(originals, v)
	}
	err = rows.Err()
	rows.Close()
	if err != nil || len(originals) != 2 {
		t.Fatal("expected two genuine same-account preview originals", len(originals), err)
	}
	type custodySnapshot struct{ full, original string }
	snapshot := func(flow identity.PreAuthTransactionID) custodySnapshot {
		t.Helper()
		var custody custodySnapshot
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT to_jsonb(b)::text,
 (to_jsonb(b)-'version'-'retirement_source_command_id'-'retirement_source_version'-'retired_at')::text
 FROM identity_social.proxy_preview_bindings b WHERE tenant_id=$1 AND flow_id=$2`, otpTenant, flow).Scan(&custody.full, &custody.original); err != nil {
			t.Fatal(err)
		}
		return custody
	}
	grant := func(v target) string {
		t.Helper()
		var settled bool
		var wire string
		if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT state='finalized' AND uses=1,to_jsonb(g)::text FROM public.capability_identity_one_use g WHERE tenant_id=$1 AND subject_id=$2 AND origin_command_id=$3 AND purpose='identity.oauth.callback'`, otpTenant, v.flow, base64.RawURLEncoding.EncodeToString(v.origin)).Scan(&settled, &wire); err != nil || !settled {
			t.Fatal("original preview grant was not authentically spent", err)
		}
		return wire
	}
	first, other := originals[0], originals[1]
	firstBefore, otherBefore := snapshot(first.flow), snapshot(other.flow)
	firstGrant, otherGrant := grant(first), grant(other)
	exchanges, revocations := provider.exchanges.Load(), provider.proxyRevocations.Load()
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	request := oauthpg.ProxyPreviewUnlinkRetirementRequest{CommandID: command, FlowID: first.flow, OriginCommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(first.origin))}
	wrong := request
	wrong.CommandID, err = identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	wrong.OriginCommandID = identity.CommandID(base64.RawURLEncoding.EncodeToString(other.origin))
	denied, err := f.RetireUnlinkedOAuthProxyPreviewOrigin(ctx, event, wrong)
	if err == nil || denied.Outcome == identity.CommitOutcomeCommitted || snapshot(first.flow) != firstBefore || snapshot(other.flow) != otherBefore {
		t.Fatal("another original or unlink source changed custody", err)
	}
	result, err := f.RetireUnlinkedOAuthProxyPreviewOrigin(ctx, event, request)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine committed unlink did not retire its exact associated preview", err)
	}
	var retired bool
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT b.version=3 AND b.proof_ciphertext IS NULL AND b.settled_at IS NOT NULL AND b.retired_at>=b.settled_at
 AND b.retirement_source_command_id=$3 AND b.retirement_source_version=a.social_link_version+1
 FROM identity_social.proxy_preview_bindings b JOIN identity_social.proxy_preview_account_associations a USING (tenant_id,flow_id)
 WHERE b.tenant_id=$1 AND b.flow_id=$2`, otpTenant, first.flow, proxyUnlinkCommandBytes(t, event.Metadata["identity.command_id"])).Scan(&retired); err != nil || !retired || snapshot(first.flow).original != firstBefore.original {
		t.Fatal("exact retirement did not preserve original settled provenance", err)
	}
	if snapshot(other.flow) != otherBefore || grant(first) != firstGrant || grant(other) != otherGrant || provider.exchanges.Load() != exchanges || provider.proxyRevocations.Load() != revocations {
		t.Fatal("retirement changed another artifact, spent grant or provider work")
	}
	event.Attempts++
	event.AvailableAt = event.AvailableAt.Add(time.Second)
	again, err := f.RetireUnlinkedOAuthProxyPreviewOrigin(ctx, event, request)
	if err != nil || !reflect.DeepEqual(again, result) {
		t.Fatal("exact unlink retirement replay did not preserve the native result", err)
	}
	var audits, events int
	if err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),(SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1)`, proxyUnlinkCommandBytes(t, string(command))).Scan(&audits, &events); err != nil || audits != 1 || events != 1 {
		t.Fatal("retirement replay duplicated audit or lifecycle effects", audits, events, err)
	}
}

func proxyUnlinkCommandBytes(t *testing.T, command string) []byte {
	t.Helper()
	wire, err := base64.RawURLEncoding.Strict().DecodeString(command)
	if err != nil || len(wire) != 16 {
		t.Fatal("invalid original command ID", err)
	}
	return wire
}
