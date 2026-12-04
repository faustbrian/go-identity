//go:build integration

package reference_test

import (
	"context"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

func TestReferencePostgresSocialUnlinkProviderRevocation(t *testing.T) {
	for _, mode := range []string{"acknowledged", "refused", "unknown"} {
		t.Run(mode, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
				postgresBaseline: true, linkedAccountList: true, socialOIDCUnlinkHTTPS: true,
				socialProviderUnlinkRemote: mode,
			}, true)
		})
	}
}

func proveReferenceProviderUnlinkDispatch(t *testing.T, ctx context.Context, d reference.ReferenceDependencies,
	features reference.FeatureSet, fixture *referenceProviderRefreshFixture, user identity.UserID,
) {
	t.Helper()
	const custody = `SELECT state, token_ciphertext IS NOT NULL,
NOT EXISTS(SELECT 1 FROM identity_social.token_sets WHERE tenant_id=$1 AND user_id=$2)
FROM identity_social.unlink_revocations WHERE tenant_id=$1 AND user_id=$2`
	var state string
	var retained, erased bool
	if err := d.PostgreSQL.Raw().QueryRow(ctx, custody, otpTenant, string(user)).Scan(&state, &retained, &erased); err != nil ||
		state != "pending" || !retained || !erased || fixture.revokeSends.Load() != 0 {
		t.Fatal("local unlink did not atomically detach the original grant before dispatch", err)
	}
	var event outbox.Envelope
	const readEvent = `SELECT m.id,m.topic,m.payload,m.payload_version,m.metadata,m.ordering_key,m.idempotency_key,m.attempts,m.available_at,m.created_at
FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id
WHERE b.tenant_id=$1 AND m.topic='social_provider.unlinked.v1'`
	if err := d.PostgreSQL.Raw().QueryRow(ctx, readEvent, otpTenant).Scan(&event.ID, &event.Topic, &event.Payload, &event.PayloadVersion,
		&event.Metadata, &event.OrderingKey, &event.IdempotencyKey, &event.Attempts, &event.AvailableAt, &event.CreatedAt); err != nil {
		t.Fatal("local unlink did not publish its existing lifecycle event", err)
	}
	want := oauthpg.UnlinkProviderRevocationState(fixture.revokeMode)
	if state, err := features.ObserveSocialProviderUnlink(ctx, event); err != nil || state != oauthpg.UnlinkProviderRevocationPending || fixture.revokeSends.Load() != 0 {
		t.Fatalf("read-only lookup did not preserve pending work: state=%q error=%v", state, err)
	}
	result, err := features.ConsumeSocialProviderUnlink(ctx, event)
	if err != nil || result != want || fixture.revokeSends.Load() != 1 {
		t.Fatalf("deferred provider result: got %q; sends=%d; error=%v", result, fixture.revokeSends.Load(), err)
	}
	event.Attempts++
	event.AvailableAt = event.AvailableAt.Add(time.Second)
	result, err = features.ConsumeSocialProviderUnlink(ctx, event)
	if err != nil || result != want || fixture.revokeSends.Load() != 1 {
		t.Fatalf("relay redelivery did not retain original provider result: got %q; sends=%d; error=%v", result, fixture.revokeSends.Load(), err)
	}
	if state, err := features.ObserveSocialProviderUnlink(ctx, event); err != nil || state != want {
		t.Fatalf("read-only lookup did not retain terminal status: state=%q error=%v", state, err)
	}
	if err := d.PostgreSQL.Raw().QueryRow(ctx, custody, otpTenant, string(user)).Scan(&state, &retained, &erased); err != nil ||
		state != string(want) || retained || !erased {
		t.Fatal("terminal provider result did not erase detached custody or preserve local removal", err)
	}
}
