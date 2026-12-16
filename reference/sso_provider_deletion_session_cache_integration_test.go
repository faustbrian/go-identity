//go:build integration

package reference_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/faustbrian/go-sso"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestReferencePostgresSSOProviderDeletionSessionCache(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true,
		ssoProviderDeletionHTTPS: true, ssoProviderDeletionSession: true, ssoProviderDeletionSessionCache: true})
}

func denyReferenceSSOProviderDeletionCacheBeforeSessionApplication(t *testing.T, ctx context.Context, features reference.FeatureSet, scope reference.SSOProviderDeletionSessionScope) {
	t.Helper()
	port, err := features.SSOProviderDeletionSessionCache()
	if err != nil {
		t.Fatal(err)
	}
	if result, err := port.Settle(ctx, scope, ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 1}); err == nil || result.Progress.Revision != 0 {
		t.Fatal("cache advanced before native session retirement/application", err)
	}
	if result, err := port.Apply(ctx, scope, ""); err == nil || result.Acknowledgement.Valid() {
		t.Fatal("cache acknowledged before native session retirement/application", err)
	}
}

// Called only after the existing HTTPS fixture has created a genuine original
// enterprise session, admitted its provider deletion, retired the native session
// and applied its signed session receipt. No owner or receipt is fabricated.
func proveReferenceSSOProviderDeletionSessionCache(t *testing.T, ctx context.Context, f liveStores,
	c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig,
	stores reference.StoreSet, features reference.FeatureSet, scope reference.SSOProviderDeletionSessionScope,
	credential session.Credential, unrelated *http.Cookie, issuance identity.CommandID, proof *referenceSessionCacheProof,
) {
	t.Helper()
	port, err := features.SSOProviderDeletionSessionCache()
	if err != nil {
		t.Fatal("selected graph omitted original cache continuation", err)
	}
	reader, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	targetRequest := session.GetRequest{TenantID: otpTenant, Credential: credential}
	// This is the still-warm ordinary projection, not primary authority.
	if warm, err := reader.Get(ctx, targetRequest); err != nil || !warm.Authenticated || warm.ValidateAt(time.Now()) != nil {
		t.Fatal("fixture did not retain the actual original warm cache target", err)
	}
	unrelatedToken, err := session.ParseToken(unrelated.Value)
	if err != nil {
		t.Fatal(err)
	}
	unrelatedCredential, err := session.NewCredential(session.CredentialCookie, unrelatedToken)
	if err != nil {
		t.Fatal(err)
	}
	unrelatedRequest := session.GetRequest{TenantID: otpTenant, Credential: unrelatedCredential}
	if read, err := reader.Get(ctx, unrelatedRequest); err != nil || !read.Authenticated {
		t.Fatal("unrelated genuine operator session did not warm", err)
	}
	if ack, err := port.Apply(ctx, scope, ""); err == nil || ack.Acknowledgement.Valid() {
		t.Fatal("unsettled cache produced a consumer acknowledgement", err)
	}
	wrong := scope
	wrong.Generation++
	if _, err := port.Settle(ctx, wrong, ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 1}); err == nil {
		t.Fatal("a different admitted generation selected original cache targets")
	}
	stale, err := port.Settle(ctx, scope, ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 1, ExpectedRevision: 1})
	if !errors.Is(err, sso.ErrConflict) || stale.Progress.Revision != 0 {
		t.Fatal("stale revision changed the retained native cursor", err)
	}
	settled, err := port.Settle(ctx, scope, ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 1})
	if err != nil || settled.UnresolvedIssuance != "" || !settled.Progress.Exhausted || settled.Progress.Revision != 1 ||
		settled.Progress.After != issuance || settled.Progress.InvalidatedCount != 1 || settled.Checkpoint.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("exact native cache target did not commit its original checkpoint", err)
	}
	before := proof.reads.Load()
	if read, err := reader.Get(ctx, targetRequest); err != nil || read.Authenticated || proof.reads.Load() <= before {
		t.Fatal("invalidated original projection did not consult and deny revoked primary authority", err)
	}
	before = proof.reads.Load()
	if read, err := reader.Get(ctx, unrelatedRequest); err != nil || !read.Authenticated || proof.reads.Load() != before {
		t.Fatal("provider deletion discarded an unrelated warm projection", err)
	}
	settlementOnly := c
	settlementSelection := *c.SSOProviderDeletionSessionCache
	settlementSelection.Apply = false
	settlementOnly.SSOProviderDeletionSessionCache = &settlementSelection
	_, settlementFeatures := composeReferenceAPIKeyGraph(t, settlementOnly, deps, workers)
	if err := settlementFeatures.Initialize(ctx); err != nil {
		t.Fatal("initialize settlement-only selection over retained progress", err)
	}
	settlementPort, err := settlementFeatures.SSOProviderDeletionSessionCache()
	if err != nil {
		t.Fatal(err)
	}
	if ack, err := settlementPort.Apply(ctx, scope, ""); err == nil || ack.Acknowledgement.Valid() {
		t.Fatal("settlement-only selection applied the cache consumer")
	}
	// Rebuild the public graph with a different actual projection. Neither
	// settlement nor application can reinterpret the original retained cursor.
	other := c
	otherSession, otherCache := *c.Session, *c.Session.Cache
	otherCache.Valkey.Namespace += "-different"
	otherSession.Cache = &otherCache
	other.Session = &otherSession
	_, otherFeatures := composeReferenceAPIKeyGraph(t, other, deps, workers)
	if err := otherFeatures.Initialize(ctx); err != nil {
		t.Fatal("initialize independently selected wrong-projection graph", err)
	}
	otherPort, err := otherFeatures.SSOProviderDeletionSessionCache()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherPort.Settle(ctx, scope, ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 1, ExpectedRevision: 1}); err == nil {
		t.Fatal("different graph projection reused retained native cache progress")
	}
	if ack, err := otherPort.Apply(ctx, scope, ""); err == nil || ack.Acknowledgement.Valid() {
		t.Fatal("different graph projection acknowledged original invalidation")
	}
	applied, err := port.Apply(ctx, scope, "")
	if err != nil || applied.Command.Outcome != identity.CommitOutcomeCommitted || !applied.Acknowledgement.Valid() {
		t.Fatal("native cache consumer did not apply its signed exhausted checkpoint", err)
	}
	record := applied.Acknowledgement.Record()
	if record.ConsumerID != "identity/session/valkey" || record.CascadeID != identity.CascadeID(scope.CascadeID) ||
		record.Generation != scope.Generation || record.CheckpointVersion != settled.Progress.Revision {
		t.Fatal("cache application changed exact original consumer/checkpoint scope")
	}
	repeated, err := port.Apply(ctx, scope, "")
	if err != nil || repeated.Command.Binding != applied.Command.Binding || repeated.Acknowledgement.Record().Digest != record.Digest {
		t.Fatal("cache application replay replaced the native retained receipt", err)
	}
	state := referenceSSOProviderDeletionState(t, ctx, f, c.SSOProviderDeletion.OrganizationID, string(scope.ProviderID))
	if state.pending != 7 || state.consumers != 9 || state.cascadeState != "pending" || state.terminal != 0 {
		t.Fatal("cache continuation applied another consumer or terminalized the provider")
	}
	// Installed progress history is not runtime selection. Keep the existing
	// session/source owner, but select neither a cache transport nor this worker.
	historyOnly := c
	historyOnly.SSOProviderDeletionSessionCache = nil
	historySession := *c.Session
	historySession.Cache = nil
	historyOnly.Session = &historySession
	_, historyFeatures := composeReferenceAPIKeyGraph(t, historyOnly, deps, workers)
	if err := historyFeatures.Initialize(ctx); err != nil {
		t.Fatal("retained physical history incorrectly required runtime cache selection", err)
	}
	if handle, err := historyFeatures.SSOProviderDeletionSessionCache(); err == nil || handle != nil {
		t.Fatal("installed cache history enabled a runtime continuation")
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal("close the selected original cache graph", err)
	}
	if _, err := port.Settle(ctx, scope, ssopg.ProviderDeletionSessionCacheInvalidationQuery{Limit: 1, ExpectedRevision: 1}); err == nil {
		t.Fatal("retained cache handle survived graph closure")
	}
	if result, err := port.Apply(ctx, scope, ""); err == nil || result.Acknowledgement.Valid() {
		t.Fatal("closed graph returned retained cache acknowledgement")
	}
}
