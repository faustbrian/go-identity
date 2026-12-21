//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	"github.com/jackc/pgx/v5/stdlib"
)

type referenceCanonicalSessionCacheWitness struct {
	cache  *referenceSessionCacheProof
	handle *reference.CanonicalSessionCacheService
	event  identity.LifecycleEnvelopeV1
	proved bool
}

func TestReferencePostgresCanonicalSessionCache(t *testing.T) {
	witness := &referenceCanonicalSessionCacheWitness{cache: newReferenceSessionMembershipCacheProof(t)}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, sessionSelfDeviceList: true, sessionSelfRevoke: true,
		sessionCache: witness.cache, canonicalSessionLifecycle: &referenceCanonicalSessionLifecycleWitness{}, canonicalSessionCache: witness,
	})
	if !witness.proved {
		t.Fatal("selected actual graph-owned cache consumer did not run")
	}
}

func (*referenceCanonicalSessionCacheWitness) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.Session == nil || c.Session.Cache == nil || !c.Session.CanonicalLifecycleHistory || !c.HTTPSession.CanonicalSelfRevokeLifecycle {
		t.Fatal("canonical cache lost original configured publication/cache owners")
	}
	c.Session.CanonicalCacheHistory = true
	c.Session.Cache.CanonicalLifecycle = true
}

func (*referenceCanonicalSessionCacheWitness) installHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected native checkpoint became ready before expansion/validation")
	}
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.CanonicalSessionCacheMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(stores.CanonicalSessionCacheMigrationSource(), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("original native checkpoint expansion/validation", err)
	}
	checked, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"identity/session/postgres"}})
	if err != nil || len(checked.Statuses) != 1 || checked.Statuses[0].Compatibility != reference.MigrationCompatible {
		t.Fatal("selected native checkpoint history was not compatible", err)
	}
}

func (w *referenceCanonicalSessionCacheWitness) prove(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, cookies []*http.Cookie, proof string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	w.handle, err = features.CanonicalSessionCache()
	if err != nil {
		t.Fatal(err)
	}
	requestFor := func(cookies []*http.Cookie) session.GetRequest {
		t.Helper()
		attributes, err := c.Session.Native.Cookie.DeletionAttributes()
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range cookies {
			if cookie.Name != attributes.Name {
				continue
			}
			token, err := session.ParseToken(cookie.Value)
			if err != nil {
				t.Fatal("genuine signin omitted usable token")
			}
			credential, err := session.NewCredential(session.CredentialCookie, token)
			if err != nil {
				t.Fatal(err)
			}
			return session.GetRequest{TenantID: otpTenant, Credential: credential}
		}
		t.Fatal("genuine signin omitted selected cookie")
		return session.GetRequest{}
	}
	sibling, _ := fresh()
	request := requestFor(sibling)
	before, err := owner.Get(ctx, request)
	if err != nil || !before.Authenticated || before.ValidateAt(time.Now()) != nil {
		t.Fatal("genuine sibling did not obtain primary cache admission", err)
	}
	target, err := before.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	assertWarm := func() {
		t.Helper()
		reads := w.cache.reads.Load()
		got, err := owner.Get(ctx, request)
		if err != nil || !got.Authenticated || !got.ValidUntil().Equal(before.ValidUntil()) || w.cache.reads.Load() != reads {
			t.Fatal("warm sibling lost real cache or renewed original deadline", err)
		}
	}
	assertWarm()
	wire, err := json.Marshal(map[string]string{"sessionID": target.SessionID, "expectedVersion": strconv.FormatUint(target.Version, 10)})
	if err != nil {
		t.Fatal(err)
	}
	transport := *client
	transport.Jar = nil
	call := func(csrf string, status int) identity.CommandID {
		t.Helper()
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/session/revoke-one", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-CSRF-Token", csrf)
		response, err := transport.Do(request)
		if err != nil {
			t.Fatal("original canonical self-revoke route unavailable", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var result struct {
			CommandID     identity.CommandID `json:"commandID"`
			Disposition   string             `json:"disposition"`
			CommitOutcome string             `json:"commitOutcome"`
		}
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.StatusCode != status || json.Unmarshal(payload, &result) != nil {
			t.Fatal("bounded original self-revoke result", response.StatusCode)
		}
		if status == 200 && (result.CommandID == "" || result.Disposition != "revoked" || result.CommitOutcome != "committed") {
			t.Fatal("original native revocation was not committed")
		}
		return result.CommandID
	}
	if command := call("", http.StatusForbidden); command != "" {
		t.Fatal("cache selection weakened original CSRF admission")
	}
	assertWarm()
	command := call(proof, http.StatusOK)
	freshness, _ := session.NewFreshnessPolicy(time.Minute)
	if got, err := owner.RequireFresh(ctx, request, freshness); err == nil || got.Authenticated {
		t.Fatal("cached evidence replaced surviving primary revocation authority")
	}
	assertWarm() // Delivery is explicit; original cache deadline is unchanged.
	rawCommand, err := base64.RawURLEncoding.DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var payload []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT m.payload FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id=$2`, otpTenant, rawCommand).Scan(&payload); err != nil {
		t.Fatal("exact committed native lifecycle event unavailable", err)
	}
	w.event, err = identity.ParseLifecycleEnvelopeV1(payload)
	if err != nil || w.event.Record().CommandID != command || string(w.event.Record().AggregateID) != target.SessionID || w.event.Record().AggregateVersion != target.Version+1 {
		t.Fatal("actual original canonical event changed target/version", err)
	}
	altered := w.event.Record()
	altered.EventID = "CQkJCQkJCQkJCQkJCQkJCQ"
	foreign, err := identity.NewLifecycleEnvelopeV1(altered)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := w.handle.Apply(ctx, foreign); err == nil || out.CheckpointVersion != 0 || out.MutationVersion != 0 {
		t.Fatal("unretained event invalidated graph cache")
	}
	assertWarm()
	pending, err := w.handle.Status(ctx, w.event)
	if err != nil || pending.CheckpointVersion != 0 || pending.MutationVersion != target.Version+1 {
		t.Fatal("native original capture was not pending exact delivery", err)
	}
	confirmed, err := w.handle.Apply(ctx, w.event)
	if err != nil || confirmed.CheckpointVersion != 1 || confirmed.MutationVersion != target.Version+1 {
		t.Fatal("actual graph-owned cache effect/native confirmation failed", err)
	}
	if got, err := owner.Get(ctx, request); err != nil || got.Authenticated {
		t.Fatal("confirmed cache invalidation retained revoked authentication", err)
	}
	retained, err := features.CanonicalSessionCache()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := retained.Status(ctx, w.event); err != nil || out != confirmed {
		t.Fatal("new graph handle lost original durable confirmation", err)
	}
	if out, err := retained.Apply(ctx, w.event); err != nil || out != confirmed {
		t.Fatal("exact duplicate changed durable native confirmation", err)
	}
	caller, err := owner.Get(ctx, requestFor(cookies))
	if err != nil || !caller.Authenticated {
		t.Fatal("sibling invalidation changed original caller authority", err)
	}
	w.proved = true
}

func (w *referenceCanonicalSessionCacheWitness) disableHTTP(t *testing.T, ctx context.Context, c *reference.StoreConfiguration) {
	t.Helper()
	if c.Session == nil || !c.Session.CanonicalCacheHistory || !c.Session.CanonicalLifecycleHistory || w.handle == nil {
		t.Fatal("consumer disable discarded retained original histories")
	}
	if out, err := w.handle.Apply(ctx, w.event); err == nil || out.CheckpointVersion != 0 || out.MutationVersion != 0 {
		t.Fatal("retained graph consumer survived original Close admission")
	}
	c.Session.Cache.CanonicalLifecycle = false
}
