//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"net/netip"
	"reflect"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	organization "github.com/faustbrian/go-organization"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

// Select every owner before admission, including the disabled target's original
// SP profile. The native oracle is go-sso/postgres's
// TestNativeProviderDeletionSettlementRequiresNineOwnersAndRecoversOriginal.
// No application, receipt or exhaustion row is inserted by this fixture.
func proveReferenceNeverEnabledDeletionNineOwners(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, org organization.ID, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, rotation identity.CommandID,
	operator, auditOperator, auditApplication organization.Authentication,
	beforeNinth func(),
) {
	t.Helper()
	before := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	if before.enabled || before.version != "3" || before.generation != "1" || generation != 1 ||
		before.pending != 9 || before.consumers != 9 || before.cascadeState != "pending" {
		t.Fatal("requires the real never-enabled first-rotation pending deletion")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(cascade))
	if err != nil || len(raw) != 16 || !slices.Equal(raw, before.cascadeID) {
		t.Fatal("lost original admitted cascade")
	}
	defer clear(raw)
	credential, err := features.SSOProviderDeletionOIDCCredential()
	if err != nil {
		t.Fatal("select credential owner in the same graph", err)
	}
	sessions, err := features.SSOProviderDeletionSession()
	if err != nil {
		t.Fatal("select original session owner in the same graph", err)
	}
	cache, err := features.SSOProviderDeletionSessionCache()
	if err != nil {
		t.Fatal("select session cache owner in the same graph", err)
	}
	audit, err := features.SSOProviderDeletionAudit()
	if err != nil {
		t.Fatal("select audit owner in the same graph", err)
	}
	organizationOwner, err := features.SSOProviderDeletionOrganization()
	if err != nil {
		t.Fatal("select organization owner in the same graph", err)
	}
	authorization, err := features.SSOProviderDeletionAuthorization()
	if err != nil {
		t.Fatal("select authorization owner in the same graph", err)
	}
	authorizationCache, err := features.SSOProviderDeletionAuthorizationCache()
	if err != nil {
		t.Fatal("select role projection owner in the same graph", err)
	}
	scim, err := features.SSOProviderDeletionSCIM()
	if err != nil {
		t.Fatal("select core SCIM owner in the same graph", err)
	}
	directory, err := features.SSOProviderDeletionSCIMOrganization()
	if err != nil {
		t.Fatal("select directory owner in the same graph", err)
	}
	var appliedOwners []string
	assertPending := func() {
		t.Helper()
		want := before
		want.pending -= int64(len(appliedOwners))
		if got := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(got, want) {
			t.Fatal("consumer changed original denial, admission effects or aggregate state")
		}
		var stored []string
		var bound bool
		err := f.pool.Raw().QueryRow(ctx, `SELECT
 COALESCE(array_agg(consumer_id ORDER BY consumer_id) FILTER (WHERE state='applied'),'{}'::text[]),
 bool_and(CASE WHEN state='applied' THEN applied_command_id IS NOT NULL AND applied_at IS NOT NULL
 ELSE state='pending' AND applied_command_id IS NULL AND applied_at IS NULL END)
 FROM sso_providers.provider_deletion_consumers WHERE cascade_id=$1 AND generation=$2`, raw, generation).Scan(&stored, &bound)
		wantOwners := slices.Clone(appliedOwners)
		slices.Sort(wantOwners)
		if err != nil || !bound || !slices.Equal(stored, wantOwners) {
			t.Fatal("consumer did not retain exactly its own application", err)
		}
	}
	closed := func(owner string) {
		t.Helper()
		appliedOwners = append(appliedOwners, owner)
		assertPending()
	}
	committed := func(command identity.CommandResult, err error) {
		t.Helper()
		if err != nil || command.Outcome != identity.CommitOutcomeCommitted || command.Binding.CommandID == "" {
			t.Fatal("native owner did not retain a committed command", err)
		}
	}
	network := netip.MustParseAddr("127.0.0.1")
	sessionScope := reference.SSOProviderDeletionSessionScope{Authentication: operator, Network: network,
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	manifest, err := sessions.Manifest(ctx, sessionScope)
	if err != nil || !manifest.SP || manifest.IDP {
		t.Fatal("original admission must retain the disabled OIDC target's SP-only source manifest", err)
	}
	if out, err := cache.Apply(ctx, sessionScope, ""); err == nil || out.Acknowledgement.Valid() {
		t.Fatal("cache application invented proof before session settlement/application")
	}
	assertPending()
	settled, err := sessions.Settle(ctx, sessionScope, reference.SSOProviderDeletionSessionSettlementQuery{
		Source: ssopg.ProviderDeletionSessionSP, Limit: 1})
	if err != nil || !settled.Progress.Exhausted || settled.Progress.SettledCount != 0 {
		t.Fatal("original login owner did not prove its actual empty protected SP inventory", err)
	}
	committed(settled.Checkpoint, nil)
	ack, err := sessions.Acknowledge(ctx, sessionScope, "")
	committed(ack.Command, err)
	if !ack.Receipt.Acknowledgement.Valid() {
		t.Fatal("session owner did not sign its own retained checkpoint")
	}
	assertPending()
	sessionApplied, err := sessions.Apply(ctx, sessionScope, "")
	committed(sessionApplied.Command, err)
	closed("identity/session")
	cacheSettled, err := cache.Settle(ctx, sessionScope, ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 1})
	if err != nil || !cacheSettled.Progress.Exhausted || cacheSettled.Progress.InvalidatedCount != 0 {
		t.Fatal("selected session projection did not checkpoint its actual empty target stream", err)
	}
	committed(cacheSettled.Checkpoint, nil)
	cacheApplied, err := cache.Apply(ctx, sessionScope, "")
	committed(cacheApplied.Command, err)
	if !cacheApplied.Acknowledgement.Valid() {
		t.Fatal("session cache owner did not retain signed proof")
	}
	closed("identity/session/valkey")
	auditRequest := reference.SSOProviderDeletionAuditRequest{Authentication: auditOperator, Network: network,
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	auditAck, err := audit.Acknowledge(ctx, auditRequest)
	committed(auditAck.Command, err)
	if !auditAck.Acknowledgement.Valid() {
		t.Fatal("audit owner did not sign the original deleting command")
	}
	auditRequest.Authentication = auditApplication
	auditApplied, err := audit.Apply(ctx, auditRequest)
	committed(auditApplied.Command, err)
	closed("audit")
	organizationScope := reference.SSOProviderDeletionOrganizationScope{Authentication: auditOperator, Network: network,
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	retiredRoles, err := organizationOwner.Retire(ctx, organizationScope, 0, "")
	committed(retiredRoles.Command, err)
	if !retiredRoles.Batch.Exhausted || retiredRoles.Batch.Retired != 0 || retiredRoles.Batch.Revision != 1 {
		t.Fatal("organization owner did not prove its actual empty role tail")
	}
	organizationApplied, err := organizationOwner.Apply(ctx, organizationScope, "")
	committed(organizationApplied.Command, err)
	if !organizationApplied.Acknowledgement.Valid() {
		t.Fatal("organization owner did not retain signed batch evidence")
	}
	closed("organization")
	authorizationScope := reference.SSOProviderDeletionAuthorizationScope{Authentication: auditOperator, Network: network,
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	authorizationApplied, err := authorization.Apply(ctx, authorizationScope, "")
	committed(authorizationApplied.Command, err)
	if !authorizationApplied.Acknowledgement.Valid() {
		t.Fatal("authorization owner did not authenticate organization proof")
	}
	closed("authorization")
	scimScope := reference.SSOProviderDeletionSCIMScope{Authentication: auditOperator, Network: network,
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	scimSettled, err := scim.Settle(ctx, scimScope, ssopg.ProviderDeletionSCIMSettlementQuery{Limit: 1})
	if err != nil || !scimSettled.Progress.Exhausted || scimSettled.Progress.SettledCount != 0 || !scimSettled.Acknowledgement.Valid() {
		t.Fatal("SCIM owner did not independently prove its actual empty managed-connection tail", err)
	}
	closed("scim")
	directoryApplied, err := directory.Acknowledge(ctx, scimScope, "")
	committed(directoryApplied.Command, err)
	if !directoryApplied.Acknowledgement.Valid() {
		t.Fatal("directory owner did not prove both protected grant tails empty")
	}
	closed("scim/organization")
	credentialScope := reference.SSOProviderDeletionOIDCCredentialScope{Authentication: operator, Network: network,
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	retirement, err := credential.Retire(ctx, credentialScope, rotation, "")
	committed(retirement, err)
	assertPending()
	credentialApplied, err := credential.Acknowledge(ctx, credentialScope, rotation, retirement.Binding.CommandID, "")
	committed(credentialApplied.Command, err)
	if !credentialApplied.Acknowledgement.Valid() {
		t.Fatal("SSO owner did not prove native first-credential erasure")
	}
	closed("sso")
	if beforeNinth != nil {
		beforeNinth()
		assertPending()
	}
	cacheAuthorizationApplied, err := authorizationCache.Apply(ctx, authorizationScope, "")
	committed(cacheAuthorizationApplied.Command, err)
	if !cacheAuthorizationApplied.Acknowledgement.Valid() {
		t.Fatal("selected role projection did not retain its ninth proof")
	}
	closed("authorization/valkey")
	cacheReplay, err := authorizationCache.Apply(ctx, authorizationScope, "")
	committed(cacheReplay.Command, err)
	if !reflect.DeepEqual(cacheReplay.Command, cacheAuthorizationApplied.Command) {
		t.Fatal("ninth-owner replay changed the original committed command")
	}
	assertPending()
}

// Requires the separate native-delegating finalization port donor. All nine
// applications below still come from the single original Reference graph.
func proveReferenceNeverEnabledDeletionFinalization(t *testing.T, ctx context.Context, f liveStores,
	features reference.FeatureSet, org organization.ID, provider sso.ProviderID,
	cascade organization.CascadeID, generation uint64, rotation identity.CommandID,
	operator, auditOperator, auditApplication organization.Authentication,
) {
	t.Helper()
	finalizer, err := features.SSOProviderDeletionFinalization()
	if err != nil {
		t.Fatal("original graph did not explicitly select native finalization", err)
	}
	scope := reference.SSOProviderDeletionSessionScope{Authentication: operator, Network: netip.MustParseAddr("127.0.0.1"),
		ProviderID: provider, CascadeID: cascade, Generation: generation}
	original := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	foreign := scope
	foreign.CascadeID = organization.CascadeID(enterpriseCommand(t))
	if out, err := finalizer.Settle(ctx, foreign, 3, ""); err == nil || out.Cascade.Status == organization.CascadeDeleted || out.TerminalEventID != "" {
		t.Fatal("foreign cascade disclosed terminal completion", err)
	}
	if got := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(got, original) {
		t.Fatal("foreign settlement changed the original pending generation")
	}
	var failed identity.CommandID
	proveReferenceNeverEnabledDeletionNineOwners(t, ctx, f, features, org, provider, cascade, generation, rotation,
		operator, auditOperator, auditApplication, func() {
			out, err := finalizer.Settle(ctx, scope, 3, "")
			if err == nil || out.Cascade.Status == organization.CascadeDeleted || out.TerminalEventID != "" {
				t.Fatal("eight genuine owner proofs substituted for the ninth", err)
			}
			if out.Command.Binding.CommandID != "" {
				if out.Command.Outcome != identity.CommitOutcomeNotCommitted {
					t.Fatal("premature settlement did not prove noncommit; no successor is authorized")
				}
				failed = out.Command.Binding.CommandID
			}
		})
	pending := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider))
	if pending.pending != 0 || pending.cascadeState != "pending" {
		t.Fatal("nine consumer applications bypassed distinct owner terminalization")
	}
	settled, err := finalizer.Settle(ctx, scope, 3, failed)
	if err != nil || settled.Command.Outcome != identity.CommitOutcomeCommitted || settled.Command.Binding.CommandID == "" ||
		settled.Cascade.Validate() != nil || settled.Cascade.Status != organization.CascadeDeleted ||
		settled.Cascade.CascadeID != cascade || settled.Cascade.Generation != generation || settled.TerminalEventID == "" {
		t.Fatal("selected native owner did not terminalize the original exact nine-proof generation", err)
	}
	want := pending
	want.cascadeState = "deleted"
	want.terminal++
	if got := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(got, want) {
		t.Fatal("terminalization changed denial/admission history or failed to emit one terminal event")
	}
	for range 2 {
		reopened, err := features.SSOProviderDeletionFinalization()
		if err != nil {
			t.Fatal(err)
		}
		replayed, err := reopened.Settle(ctx, scope, 3, failed)
		if err != nil || !reflect.DeepEqual(replayed, settled) {
			t.Fatal("exact terminal replay changed its original native result", err)
		}
		if got := referenceSSOProviderDeletionState(t, ctx, f, string(org), string(provider)); !reflect.DeepEqual(got, want) {
			t.Fatal("terminal replay repeated effects or restored provider authority")
		}
	}
}
