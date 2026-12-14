//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresOrganizationCompletedMFAInvitationListMine(t *testing.T) {
	witness := &referenceOrganizationMFAInvitationMineWitness{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaOTPEnrollment: true, organizationMFAInvitationMine: witness,
	}, true)
	if !witness.completed {
		t.Fatal("invitation recipient consumer never received the genuine completed OTP session")
	}
}

type referenceOrganizationMFAInvitationMineWitness struct {
	completed      bool
	writerPrepared bool
	writerFeatures reference.FeatureSet
	writerWorkers  reference.WorkerSet
}

func snapshotReferenceOrganizationMFAInvitationWriter(t *testing.T, c reference.StoreConfiguration, origin string) reference.StoreConfiguration {
	t.Helper()
	if c.PasswordSignin == nil || c.PasswordSignin.MFA != nil || c.PasswordVerification == nil || c.Delivery == nil {
		t.Fatal("ordinary invitation writer must be captured before selecting MFA")
	}
	signin := *c.PasswordSignin
	c.PasswordSignin = &signin
	verification := *c.PasswordVerification
	verification.Native.Targets = slices.Clone(verification.Native.Targets)
	c.PasswordVerification = &verification
	delivery := *c.Delivery
	delivery.Enqueue.Policies = maps.Clone(delivery.Enqueue.Policies)
	delivery.Enqueue.Custody.ProviderProfiles = maps.Clone(delivery.Enqueue.Custody.ProviderProfiles)
	delivery.Templates = slices.Clone(delivery.Templates)
	c.Delivery = &delivery
	configureReferenceOrganization(t, &c, origin)
	return c
}

func (w *referenceOrganizationMFAInvitationMineWitness) prepareWriter(
	t *testing.T, ctx context.Context, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	worker deliverypg.WorkerConfig, modules []reference.ModuleID,
) {
	t.Helper()
	stores, err := reference.ComposeStoresWithOrganizationMFAPasswordInvitationReads(c, deps)
	if err != nil {
		t.Fatal("compose selected ordinary organization writer and completed-MFA invitation reader", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := stores.Close(bounded); err != nil {
			t.Error("close borrowed invitation reader graph", err)
		}
	})
	owners := append(slices.Clone(modules), "organization/postgres")
	plan := applyRequest(t, ctx, stores, owners)
	if len(plan.Plan.Steps) != 0 {
		plan.CommandID = commandIDForReference(t)
		plan.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("mfa-invitation-writer-migrations"))
		if err != nil {
			t.Fatal(err)
		}
		if out, err := stores.ReferenceMigrationApply(ctx, plan); err != nil || out.Result.State() != reference.MigrationApplied {
			t.Fatal("apply ordinary organization writer's pending native histories", err)
		}
	}
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	invitationWorker := worker
	invitationWorker.ProviderConfigVersion = c.Organization.Invitations.ProviderVersion
	workers, err := reference.ComposeWorkers(stores, providers, worker, invitationWorker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize original ordinary writer graph", err)
	}
	w.writerFeatures, w.writerWorkers, w.writerPrepared = features, workers, true
}

func (w *referenceOrganizationMFAInvitationMineWitness) proveWithWriter(
	t *testing.T, ctx context.Context, f liveStores,
	deps reference.ReferenceDependencies, config reference.ReferenceConfig, handler *atomic.Pointer[http.Handler],
	client *http.Client, base, origin string, messages <-chan string,
	credential session.Credential, actor identity.UserID,
) {
	t.Helper()
	if !w.writerPrepared {
		t.Fatal("ordinary organization writer must initialize before the MFA migration suffix")
	}
	server, err := reference.NewServer(config, deps, w.writerFeatures)
	if err != nil {
		t.Fatal(err)
	}
	original := handler.Load()
	if original == nil {
		t.Fatal("original HTTPS handler missing")
	}
	next := server.Handler()
	handler.Store(&next)
	defer handler.Store(original)
	w.prove(t, ctx, f, w.writerFeatures, w.writerWorkers, client, base, origin, messages, credential, actor,
		w.writerFeatures.ListOwnMFAPasswordOrganizationInvitations)
}

// The ordinary writer and completed-MFA reader share the original primary but
// retain their separate supported session profiles. The callback receives the
// real native ListMine method; it never replaces authentication or storage.
func (w *referenceOrganizationMFAInvitationMineWitness) prove(
	t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, workers reference.WorkerSet,
	client *http.Client, base, origin string, messages <-chan string,
	credential session.Credential, actor identity.UserID,
	list func(context.Context, organization.MFAPasswordInvitationListMineRequest) (organization.InvitationListMineResult, error),
) {
	t.Helper()
	if w == nil || list == nil || credential.Kind() != session.CredentialCookie || !strings.HasPrefix(base, "https://") {
		t.Fatal("recipient listing requires the original completed MFA cookie and genuine HTTPS writer")
	}
	var recipient identity.IdentifierID
	var recipientVersion uint64
	if err := f.pool.Raw().QueryRow(ctx, `SELECT i.identifier_id,i.version FROM identity.identifiers i
 JOIN identity_mfa.otp_factors f ON f.tenant_id=i.tenant_id AND f.user_id=i.user_id AND f.identifier_id=i.identifier_id
 WHERE i.tenant_id=$1 AND i.user_id=$2 AND i.kind='email' AND i.verified AND i.verification_state=2 AND i.verified_at IS NOT NULL
 AND f.channel='email' AND f.state=2 AND f.confirmed_at IS NOT NULL
 AND i.version=f.identifier_version AND i.verification_version=f.verification_version`, otpTenant, string(actor)).Scan(&recipient, &recipientVersion); err != nil || recipientVersion == 0 {
		t.Fatal("original completed OTP recipient has no exact current verified email binding", err)
	}
	owner := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "mfa-invitation-owner")
	unrelated := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "mfa-invitation-unrelated")
	if owner.user == actor || unrelated.user == actor || unrelated.user == owner.user {
		t.Fatal("ordinary organization writer and invitation recipients must be distinct actual users")
	}
	post := func(path string, value any, key string, out any) {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+owner.auth.Bearer.Token())
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", key)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("ordinary owner HTTPS operation", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		defer clear(body)
		if response.StatusCode != http.StatusOK || readErr != nil || closeErr != nil || len(body) > 16384 ||
			response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Set-Cookie") != "" ||
			bytes.Contains(body, []byte(owner.auth.Bearer.Token())) || json.Unmarshal(body, out) != nil {
			t.Fatal("ordinary owner operation lost its existing HTTPS response contract", path, response.StatusCode)
		}
	}
	create := func(suffix string) organization.ID {
		t.Helper()
		var out organizationhttp.MutationResponse
		post("/v1/organization/create", map[string]string{
			"name": "MFA invitation recipient", "slug": "mfa-invitation-" + suffix,
		}, "mfa-invitation-create-"+suffix, &out)
		if !out.Committed || out.OrganizationID == "" {
			t.Fatal("genuine ordinary owner did not create an organization")
		}
		return out.OrganizationID
	}
	firstOrg, secondOrg := create("first"), create("second")
	send := func(org organization.ID, user identity.UserID, identifier identity.IdentifierID, key string) organization.Invitation {
		t.Helper()
		body := map[string]any{"organizationID": org, "organizationVersion": uint64(1), "recipientUserID": user, "recipientIdentifierID": identifier}
		var sent, retry organizationhttp.InvitationSendResponse
		post("/v1/organization/invitation-send", body, key, &sent)
		post("/v1/organization/invitation-send", body, key, &retry)
		if !sent.Committed || sent.InvitationID == "" || sent.Invitation == nil || sent.Invitation.Status != "pending" ||
			!retry.Committed || retry.CommandID != sent.CommandID || retry.InvitationID != sent.InvitationID ||
			!reflect.DeepEqual(retry.Invitation, sent.Invitation) {
			t.Fatal("ordinary original invitation send or exact retry changed retained metadata")
		}
		if _, err := workers.ProcessDeliveryOne(ctx, 1); err != nil {
			t.Fatal("actual organization invitation delivery", err)
		}
		select {
		case <-messages:
		case <-ctx.Done():
			t.Fatal("original invitation delivery absent")
		}
		var identifierVersion uint64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT version FROM identity.identifiers
 WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND verified`, otpTenant, string(user), string(identifier)).Scan(&identifierVersion); err != nil {
			t.Fatal("read actual issued recipient identifier binding", err)
		}
		return organization.Invitation{
			ID: sent.Invitation.ID, OrganizationID: sent.Invitation.OrganizationID, TenantID: otpTenant,
			RecipientUserID: user, RecipientIdentifierID: identifier, RecipientIdentifierVersion: identifierVersion,
			CreatedBy: owner.user, Role: sent.Invitation.Role, Status: organization.InvitationPending,
			Version: sent.Invitation.Version, IssuedVersion: sent.Invitation.Version, ExpiresAt: sent.Invitation.ExpiresAt,
		}
	}
	want := []organization.Invitation{
		send(firstOrg, actor, recipient, "mfa-invitation-send-first"),
		send(secondOrg, actor, recipient, "mfa-invitation-send-second"),
	}
	foreign := send(firstOrg, unrelated.user, unrelated.identifier, "mfa-invitation-send-unrelated")
	sort.Slice(want, func(i, j int) bool { return want[i].ID < want[j].ID })
	for _, invitation := range want {
		if invitation.RecipientUserID != actor || invitation.RecipientIdentifierID != recipient ||
			invitation.RecipientIdentifierVersion != recipientVersion || invitation.Status != organization.InvitationPending {
			t.Fatal("owner issuance did not retain the actual verified recipient binding")
		}
	}
	assertNonmember := func() {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM organization.memberships WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(actor)).Scan(&count); err != nil || count != 0 {
			t.Fatal("invitation listing must not require or create a recipient membership", err)
		}
	}
	assertNonmember()
	state := func() string {
		t.Helper()
		var observed string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(jsonb_build_array(invitation_id,organization_id,recipient_user_id,recipient_identifier_id,recipient_identifier_version,version,state,expires_at) ORDER BY invitation_id) FROM organization.invitations WHERE tenant_id=$1),
 (SELECT count(*) FROM organization.command_effects WHERE tenant_id=$1),
 (SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1),
 (SELECT jsonb_build_array(count(*),COALESCE(sum(uses),0)) FROM public.capability_identity_one_use WHERE tenant_id=$1),
 (SELECT count(*) FROM public.outbox_messages WHERE metadata->>'identity.command_id' IN
  (SELECT command_id::text FROM organization.command_effects WHERE tenant_id=$1))
)::text`, otpTenant).Scan(&observed); err != nil {
			t.Fatal("observe original invitation and native effect custody", err)
		}
		return observed
	}
	before := state()
	request := organization.MFAPasswordInvitationListMineRequest{
		TenantID: otpTenant, Credential: credential, Limit: 1, CorrelationID: "mfa-invitation-list-mine",
	}
	assertCurrent := func() {
		t.Helper()
		first, err := list(ctx, request)
		if err != nil || len(first.Invitations) != 1 || first.NextCursor == "" || !reflect.DeepEqual(first.Invitations[0], want[0]) {
			t.Fatal("genuine nonmember MFA recipient lost its first bounded self-only invitation page", err)
		}
		nextRequest := request
		nextRequest.Cursor = first.NextCursor
		last, err := list(ctx, nextRequest)
		if err != nil || len(last.Invitations) != 1 || last.NextCursor != "" || !reflect.DeepEqual(last.Invitations[0], want[1]) ||
			first.Invitations[0].ID == foreign.ID || last.Invitations[0].ID == foreign.ID {
			t.Fatal("genuine continuation lost the remaining self invitation or included an unrelated recipient", err)
		}
		assertNonmember()
		if state() != before {
			t.Fatal("read-only MFA recipient pages changed original invitations or native effect custody")
		}
	}
	assertCurrent()
	t.Run("current exact identifier version", func(t *testing.T) {
		changed, err := f.pool.Raw().Exec(ctx, `UPDATE identity.identifiers SET version=version+1
 WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND version=$4 AND verified`, otpTenant, string(actor), string(recipient), recipientVersion)
		if err != nil || changed.RowsAffected() != 1 {
			t.Fatal("withdraw exact original recipient identifier version", err)
		}
		defer func() {
			restored, err := f.pool.Raw().Exec(ctx, `UPDATE identity.identifiers SET version=version-1
 WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND version=$4::numeric+1`, otpTenant, string(actor), string(recipient), recipientVersion)
			if err != nil || restored.RowsAffected() != 1 {
				t.Error("restore disposable exact identifier version", err)
			}
		}()
		out, err := list(ctx, request)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(out, organization.InvitationListMineResult{}) {
			t.Fatal("withdrawn exact OTP recipient identifier released invitation metadata", err)
		}
		if state() != before {
			t.Fatal("identifier withdrawal changed retained original invitation custody")
		}
	})
	assertCurrent()
	t.Run("current completed factor generation", func(t *testing.T) {
		var generation string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT version::text FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(actor)).Scan(&generation); err != nil {
			t.Fatal("read original completed factor authority", err)
		}
		changed, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2 AND version=$3`, otpTenant, string(actor), generation)
		if err != nil || changed.RowsAffected() != 1 {
			t.Fatal("withdraw exact completed factor generation", err)
		}
		defer func() {
			restored, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version-1 WHERE tenant_id=$1 AND user_id=$2 AND version=$3::numeric+1`, otpTenant, string(actor), generation)
			if err != nil || restored.RowsAffected() != 1 {
				t.Error("restore disposable factor authority", err)
			}
		}()
		out, err := list(ctx, request)
		if !errors.Is(err, organization.ErrForbidden) || !reflect.DeepEqual(out, organization.InvitationListMineResult{}) {
			t.Fatal("withdrawn completed factor released recipient invitations", err)
		}
		if state() != before {
			t.Fatal("factor withdrawal changed retained original invitation custody")
		}
	})
	assertCurrent()
	w.completed = true
}
