//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	sessionvalkey "github.com/faustbrian/go-identity/session/valkey"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
	outboxpg "github.com/faustbrian/go-transactional-outbox/v2/postgres"
	"github.com/faustbrian/go-transactional-outbox/v2/relay"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const referenceFamilyCacheActor identity.ActorID = "BAQEBAQEBAQEBAQEBAQEBA"

type referenceSessionFamilyCacheWitness struct {
	cache *referenceSessionCacheProof
	// replay selects HTTPSession.FamilyReplayRevocation on the refresh route.
	replay bool
	// relay delivers the event through the real outbox relay and the graph's
	// publisher wrapper instead of explicit Apply calls.
	relay  bool
	proved bool
}

type referenceFamilyRecordingPublisher struct {
	mu        sync.Mutex
	published []outbox.Envelope
	observe   func(outbox.Envelope)
}

func (r *referenceFamilyRecordingPublisher) Publish(_ context.Context, e outbox.Envelope) error {
	r.observe(e)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.published = append(r.published, e)
	return nil
}

func (r *referenceFamilyRecordingPublisher) count(event identity.LifecycleEnvelopeV1) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, envelope := range r.published {
		if got, err := identity.ParseLifecycleEnvelopeV1(envelope.Payload); err == nil && got.Record().EventID == event.Record().EventID {
			n++
		}
	}
	return n
}

func referenceFamilyCacheStatus(ctx context.Context, features reference.FeatureSet, event identity.LifecycleEnvelopeV1) (sessionpg.CanonicalSessionCacheProgress, error) {
	handle, err := features.CanonicalSessionFamilyCache()
	if err != nil {
		return sessionpg.CanonicalSessionCacheProgress{}, err
	}
	return handle.Status(ctx, event)
}

type referenceFamilyHTTPS struct {
	client       *http.Client
	base, origin string
}

type referenceSessionFamilyCachePolicy struct{ fallback authorization.Service }

func (p referenceSessionFamilyCachePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	if c.PolicyRevision == 9 && string(r.Tenant) == otpTenant && r.Resource.Type == "identity.user" {
		rotation := r.Action == authorization.Action(session.RotateOperation().OperationID) && r.Subject.Kind == authorization.SubjectUser && string(r.Resource.ID) == string(r.Subject.ID)
		family := r.Action == authorization.Action(session.CanonicalRevokeFamilyOperation().OperationID) && r.Subject.Kind == authorization.SubjectServiceAccount && string(r.Subject.ID) == string(referenceFamilyCacheActor)
		if rotation || family {
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
	}
	return p.fallback.Decide(ctx, c)
}

func TestReferencePostgresCanonicalSessionFamilyCache(t *testing.T) {
	requireReferenceAuthorizationPreloginCluster(t)
	witness := &referenceSessionFamilyCacheWitness{cache: newReferenceSessionMembershipCacheProof(t), replay: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionCache: witness.cache, canonicalSessionFamilyCache: witness})
	if !witness.proved {
		t.Fatal("actual original family graph consumer did not run")
	}
}

// The deployment's outbox relay, wrapped by CanonicalSessionFamilyCachePublisher,
// carries the HTTPS replay's family event to Valkey without a manual Apply.
func TestReferencePostgresSessionFamilyCacheOutboxRelay(t *testing.T) {
	requireReferenceAuthorizationPreloginCluster(t)
	witness := &referenceSessionFamilyCacheWitness{cache: newReferenceSessionMembershipCacheProof(t), replay: true, relay: true}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionCache: witness.cache, canonicalSessionFamilyCache: witness})
	if !witness.proved {
		t.Fatal("relay family cache journey did not run")
	}
}

// Without FamilyReplayRevocation the same refresh route only denies a retired
// cookie: no family event is published and every sibling keeps its admission.
func TestReferencePostgresSessionFamilyReplayDisabled(t *testing.T) {
	requireReferenceAuthorizationPreloginCluster(t)
	witness := &referenceSessionFamilyCacheWitness{cache: newReferenceSessionMembershipCacheProof(t)}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, sessionCache: witness.cache, canonicalSessionFamilyCache: witness})
	if !witness.proved {
		t.Fatal("disabled family replay journey did not run")
	}
}

func (w *referenceSessionFamilyCacheWitness) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.Session == nil || c.Session.Cache == nil || c.HTTPSession == nil || c.HTTPSession.Refresh == nil {
		t.Fatal("family witness lost original native/cache/refresh owners")
	}
	c.HTTPSession.FamilyReplayRevocation = w.replay
	c.Session.RotationHistory = true
	c.Session.CanonicalLifecycleHistory = true
	c.Session.CanonicalFamilyCacheHistory = true
	c.Session.CanonicalFamilyCache = &reference.SessionFamilyCacheConfiguration{ActorID: referenceFamilyCacheActor}
}

func (*referenceSessionFamilyCacheWitness) installHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("family graph became ready without original native expansion")
	}
	(&referenceCanonicalSessionLifecycleWitness{}).installHistory(t, ctx, f, stores)
	db := stdlib.OpenDB(*f.pool.Raw().Config().ConnConfig)
	defer db.Close()
	backend, err := migrationpg.New(db)
	if err != nil {
		t.Fatal(err)
	}
	backend, err = backend.ForNamespace(reference.CanonicalSessionFamilyCacheMigrationNamespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(stores.CanonicalSessionFamilyCacheMigrationSource(), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("official original family expansion/validation", err)
	}
}

func referenceFamilyCookie(t *testing.T, c reference.StoreConfiguration, cookies []*http.Cookie) (session.Token, session.GetRequest) {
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
			t.Fatal("actual signin cookie is malformed")
		}
		credential, err := session.NewCredential(session.CredentialCookie, token)
		if err != nil {
			t.Fatal(err)
		}
		return token, session.GetRequest{TenantID: otpTenant, Credential: credential}
	}
	t.Fatal("actual signin did not deliver original session cookie")
	return session.Token{}, session.GetRequest{}
}

// Add trusted test storage, not another native issuance. The original signed-in
// cookie and real rotation alone supply the replay guard's authority. Preserve
// the source's native schema/provenance and lifetime, with fresh lookup/CSRF and
// exact independent session scope, then require actual primary admission.
func referenceFamilyStoredSibling(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, primary *session.SessionService, original session.Session) session.GetRequest {
	t.Helper()
	source, err := original.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.NewToken(32)
	if err != nil {
		t.Fatal(err)
	}
	lookup, err := token.Digest(c.Session.Native.Validation.LookupKeys[0], string(source.TenantID))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sessionpg.SessionAuthorityKeys(source.TenantID, source.UserID, source.FamilyID, string(id))
	if err != nil {
		t.Fatal(err)
	}
	vector, err := source.Authority.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	vector.Session.ScopeKey = keys.Session
	csrfToken, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	csrf, err := csrfToken.Digest(c.PasswordSignin.Native.CSRFKey, session.CSRFBinding{TenantID: source.TenantID, SessionID: string(id), SessionVersion: source.Version})
	if err != nil {
		t.Fatal(err)
	}
	csrfSpec, err := csrf.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	schema := pgx.Identifier{c.Session.Native.Execution.Repository.Schema}.Sanitize()
	var payload []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT record FROM `+schema+`.sessions WHERE tenant_id=$1 AND session_id=$2`, string(source.TenantID), source.SessionID).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var record map[string]json.RawMessage
	if err := json.Unmarshal(payload, &record); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{"SessionID": string(id), "Lookup": lookup, "Authority": vector, "CSRF": csrfSpec} {
		record[name], err = json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
	}
	payload, err = json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := f.pool.Raw().Exec(ctx, `INSERT INTO `+schema+`.sessions(tenant_id,session_id,user_id,family_id,version,family_version,state,digest_version,digest,expires_at,record)
 SELECT tenant_id,$3,user_id,family_id,version,family_version,'active',$4,$5,expires_at,$6::jsonb FROM `+schema+`.sessions WHERE tenant_id=$1 AND session_id=$2`, string(source.TenantID), source.SessionID, string(id), int64(lookup.KeyVersion), lookup.Sum[:], payload)
	if err != nil || changed.RowsAffected() != 1 {
		t.Fatal("trusted sibling storage fixture", err)
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	request := session.GetRequest{TenantID: source.TenantID, Credential: credential}
	if got, err := primary.Get(ctx, request); err != nil || !got.Authenticated {
		t.Fatal("native reader denied complete sibling fixture", err)
	}
	return request
}

func (h referenceFamilyHTTPS) do(t *testing.T, ctx context.Context, method, path, csrf string, cookies []*http.Cookie, body []byte) (*http.Response, []byte) {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, method, h.base+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", h.origin)
		request.Header.Set("X-CSRF-Token", csrf)
	}
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	response, err := h.client.Do(request)
	if err != nil {
		t.Fatal("actual family HTTPS request failed", err)
	}
	payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	if readErr != nil || closeErr != nil || len(payload) > 16384 || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("family HTTPS response exceeded its bound or lost response protection")
	}
	return response, payload
}

func (h referenceFamilyHTTPS) refresh(t *testing.T, ctx context.Context, cookies []*http.Cookie, csrf string, version uint64) (*http.Response, sessionhttp.RefreshResponse) {
	t.Helper()
	body, err := json.Marshal(map[string]uint64{"expectedVersion": version})
	if err != nil {
		t.Fatal(err)
	}
	response, payload := h.do(t, ctx, http.MethodPost, "/v1/session/refresh", csrf, cookies, body)
	var out sessionhttp.RefreshResponse
	if json.Unmarshal(payload, &out) != nil {
		t.Fatal("actual refresh response is malformed")
	}
	return response, out
}

func (h referenceFamilyHTTPS) authenticated(t *testing.T, ctx context.Context, cookies []*http.Cookie) bool {
	t.Helper()
	response, payload := h.do(t, ctx, http.MethodGet, "/v1/session/get", "", cookies, nil)
	var out sessionhttp.GetResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &out) != nil {
		t.Fatal("actual session read failed")
	}
	return out.Authenticated
}

// referenceFamilyEvents returns every committed family event for one family.
func referenceFamilyEvents(t *testing.T, ctx context.Context, f liveStores, family string) []identity.LifecycleEnvelopeV1 {
	t.Helper()
	rows, err := f.pool.Raw().Query(ctx, `SELECT m.payload FROM public.outbox_messages m JOIN public.identity_outbox_bindings b ON b.effect_id=m.id ORDER BY m.id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []identity.LifecycleEnvelopeV1
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			t.Fatal(err)
		}
		event, err := identity.ParseLifecycleEnvelopeV1(payload)
		if err != nil {
			continue // Other outbox producers use their own payload formats.
		}
		record := event.Record()
		if record.Schema == identity.LifecycleSessionFamilyRevokedV1 && string(record.AggregateID) == family {
			events = append(events, event)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

func (w *referenceSessionFamilyCacheWitness) prove(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies,
	stores reference.StoreSet, features reference.FeatureSet, workerConfigs []deliverypg.WorkerConfig, https referenceFamilyHTTPS, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	worker, err := features.CanonicalSessionFamilyCache()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := features.CanonicalSessionCache(); err == nil {
		t.Fatal("family selection activated single-session consumer")
	}
	owner, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	execution := c.Session.Native.Execution
	validation := c.Session.Native.Validation
	validation.Clock = execution.Clock
	primary, err := sessionpg.NewSessionService(f.pool, sessionpg.SessionServiceConfig{Repository: execution.Repository, Profile: sessionpg.IdentifierAdmissionConfig(execution.Profile), Validation: validation})
	if err != nil {
		t.Fatal(err)
	}
	if len(cookies) != 1 || csrf == "" {
		t.Fatal("family journey requires genuine persistent signin custody")
	}
	_, originalRequest := referenceFamilyCookie(t, c, cookies)
	original, err := primary.Get(ctx, originalRequest)
	if err != nil || !original.Authenticated {
		t.Fatal("original HTTPS cookie lacks native admission", err)
	}
	sibling := referenceFamilyStoredSibling(t, ctx, f, c, primary, original.Session)
	before, err := original.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	lifetime, err := original.Session.Lifetime(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Honor real original eligibility. No persisted time, deadline or clock is rewritten.
	timer := time.NewTimer(max(0, time.Until(original.RefreshEligibleAt)) + 50*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("original family rotation eligibility exceeded journey budget")
	}
	response, rotated := https.refresh(t, ctx, cookies, csrf, before.Version)
	if response.StatusCode != http.StatusOK || rotated.CommitOutcome != "committed" || rotated.Version != before.Version+1 || len(response.Cookies()) != 2 {
		t.Fatal("actual HTTPS refresh did not rotate the original cookie", response.StatusCode, rotated.Error)
	}
	successorCookies := response.Cookies()
	_, successor := referenceFamilyCookie(t, c, successorCookies)
	requests := []session.GetRequest{successor, sibling}
	var positives []session.GetResult
	for i, request := range requests {
		got, err := owner.Get(ctx, request)
		if err != nil || !got.Authenticated {
			t.Fatal("real graph sibling cache admission", i, err)
		}
		positives = append(positives, got)
	}
	nextLife, err := positives[0].Session.Lifetime(time.Now())
	if err != nil || !nextLife.AbsoluteExpiresAt.Equal(lifetime.AbsoluteExpiresAt) {
		t.Fatal("original rotation extended absolute expiry", err)
	}
	if len(referenceFamilyEvents(t, ctx, f, before.FamilyID)) != 0 {
		t.Fatal("ordinary rotation published a family revocation")
	}

	if !w.replay {
		// The route exists but only denies: siblings stay admitted, no event.
		for range 2 {
			response, denied := https.refresh(t, ctx, cookies, csrf, before.Version)
			if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" || denied.CommitOutcome != "none" || len(response.Header.Values("Set-Cookie")) != 0 {
				t.Fatal("unselected replay guard changed retired-cookie denial", response.StatusCode, denied.Error)
			}
		}
		for i, request := range requests {
			if got, err := primary.Get(ctx, request); err != nil || !got.Authenticated {
				t.Fatal("unselected replay guard revoked a sibling", i, err)
			}
		}
		if !https.authenticated(t, ctx, successorCookies) {
			t.Fatal("unselected replay guard revoked the rotated successor over HTTPS")
		}
		if len(referenceFamilyEvents(t, ctx, f, before.FamilyID)) != 0 {
			t.Fatal("unselected replay guard published a family revocation")
		}
		w.proved = true
		return
	}

	otherCookies, _ := fresh()
	_, other := referenceFamilyCookie(t, c, otherCookies)
	otherPositive, err := owner.Get(ctx, other)
	if err != nil || !otherPositive.Authenticated {
		t.Fatal("unrelated original native family admission", err)
	}
	crypto, err := envelope.NewService(deps.EnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	codec, err := session.NewEncryptedCacheCodec(primary, crypto, c.Session.Cache.Codec)
	if err != nil {
		t.Fatal(err)
	}
	cacheConfig := c.Session.Cache.Valkey
	cacheConfig.LookupKeys = c.Session.Native.Validation.LookupKeys
	projection, err := sessionvalkey.New(ctx, cacheConfig, codec, execution.Clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(projection.Close)
	var stale []sessionvalkey.Checkpoint
	var fillEvidence []session.GetResult
	for _, request := range requests {
		checkpoint, err := projection.Checkpoint(ctx, request)
		if err != nil {
			t.Fatal(err)
		}
		admission, err := projection.Get(ctx, request)
		if err != nil || !admission.Authenticated {
			t.Fatal("same concrete projection lost original admission", err)
		}
		stale = append(stale, checkpoint)
		fillEvidence = append(fillEvidence, admission)
	}
	schema := pgx.Identifier{execution.Repository.Schema}.Sanitize()
	first, _ := positives[0].Session.Bindings()
	second, _ := positives[1].Session.Bindings()
	snapshot := func() string {
		t.Helper()
		var result string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_array(session_id,version,family_version,expires_at,record) ORDER BY session_id)::text FROM `+schema+`.sessions WHERE tenant_id=$1 AND session_id IN ($2,$3)`, otpTenant, first.SessionID, second.SessionID).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	kept := snapshot()
	// Rewarm just before the replay so the bounded 20s positives are still
	// live when the undelivered event is checked against their deadlines.
	for i, request := range requests {
		got, err := owner.Get(ctx, request)
		if err != nil || !got.Authenticated {
			t.Fatal("real graph sibling cache rewarm", i, err)
		}
		positives[i] = got
	}
	otherPositive, err = owner.Get(ctx, other)
	if err != nil || !otherPositive.Authenticated {
		t.Fatal("unrelated cache rewarm", err)
	}

	// The attacker replays the rotated-away cookie on the real refresh route,
	// twice concurrently and once more afterwards. Distinct commands race for
	// the same native family CAS: every replay is denied and exactly one
	// family event commits.
	type replayOutcome struct {
		status  int
		out     sessionhttp.RefreshResponse
		cookies int
	}
	outcomes := make(chan replayOutcome, 2)
	start := make(chan struct{})
	for range 2 {
		go func() {
			<-start
			body, _ := json.Marshal(map[string]uint64{"expectedVersion": before.Version})
			request, err := http.NewRequestWithContext(ctx, http.MethodPost, https.base+"/v1/session/refresh", bytes.NewReader(body))
			if err != nil {
				outcomes <- replayOutcome{}
				return
			}
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", https.origin)
			request.Header.Set("X-CSRF-Token", csrf)
			for _, cookie := range cookies {
				request.AddCookie(cookie)
			}
			response, err := https.client.Do(request)
			if err != nil {
				outcomes <- replayOutcome{}
				return
			}
			defer response.Body.Close()
			var out sessionhttp.RefreshResponse
			_ = json.NewDecoder(io.LimitReader(response.Body, 16384)).Decode(&out)
			outcomes <- replayOutcome{status: response.StatusCode, out: out, cookies: len(response.Header.Values("Set-Cookie"))}
		}()
	}
	close(start)
	for range 2 {
		got := <-outcomes
		if got.status != http.StatusUnauthorized || got.out.Error != "unauthenticated" || got.out.CommitOutcome != "none" || got.cookies != 0 {
			t.Fatal("concurrent retired-cookie replay was not denied", got.status, got.out.Error)
		}
	}
	response, denied := https.refresh(t, ctx, cookies, csrf, before.Version)
	if response.StatusCode != http.StatusUnauthorized || denied.Error != "unauthenticated" || denied.CommitOutcome != "none" || len(response.Header.Values("Set-Cookie")) != 0 {
		t.Fatal("repeat retired-cookie replay was not denied", response.StatusCode, denied.Error)
	}
	events := referenceFamilyEvents(t, ctx, f, before.FamilyID)
	if len(events) != 1 {
		t.Fatal("HTTPS replay did not publish exactly one family revocation", len(events))
	}
	event := events[0]
	record := event.Record()
	if record.AggregateVersion != before.FamilyVersion+1 || record.Actor.ID != identity.SubjectID(referenceFamilyCacheActor) || string(record.TenantID) != otpTenant {
		t.Fatal("original outbox changed family event identity")
	}
	assertWarm := func() {
		t.Helper()
		for i, request := range requests {
			got, err := owner.Get(ctx, request)
			if err != nil || !got.Authenticated || !got.ValidUntil().Equal(positives[i].ValidUntil()) {
				t.Fatal("undelivered family event changed original cache deadline", i, err)
			}
		}
	}
	assertOther := func(stage string) {
		t.Helper()
		got, err := owner.Get(ctx, other)
		if err != nil || !got.Authenticated || !got.ValidUntil().Equal(otherPositive.ValidUntil()) {
			t.Fatal("family effect changed unrelated cache/expiry", stage, got.Authenticated, got.ValidUntil(), otherPositive.ValidUntil(), err)
		}
		if got, err := primary.Get(ctx, other); err != nil || !got.Authenticated {
			t.Fatal("family effect changed unrelated primary authority", err)
		}
	}
	for i, request := range requests {
		if got, err := primary.Get(ctx, request); err != nil || got.Authenticated {
			t.Fatal("native authority retained revoked sibling", i, err)
		}
	}
	assertWarm()
	if w.relay {
		// The deployment's own outbox relay, with its broker publisher wrapped
		// by the graph, delivers the committed event to the cache without any
		// manual Apply call. The first confirmation is made to fail, so the
		// relay must publish, retry, publish again and then confirm.
		pending := sessionpg.CanonicalSessionCacheProgress{MutationVersion: before.FamilyVersion + 1}
		want := sessionpg.CanonicalSessionCacheProgress{CheckpointVersion: 1, MutationVersion: before.FamilyVersion + 1}
		next := &referenceFamilyRecordingPublisher{observe: func(envelope outbox.Envelope) {
			got, err := identity.ParseLifecycleEnvelopeV1(envelope.Payload)
			if err != nil || got.Record().EventID != event.Record().EventID {
				return
			}
			// Publication must precede cache confirmation on every delivery.
			if status, err := referenceFamilyCacheStatus(ctx, features, event); err != nil || status != pending {
				t.Error("family event was published after its cache confirmation", status, err)
			}
		}}
		publisher, err := features.CanonicalSessionFamilyCachePublisher(next)
		if err != nil {
			t.Fatal(err)
		}
		store, err := outboxpg.NewStore(f.pool.Raw(), outboxpg.StoreConfig{})
		if err != nil {
			t.Fatal(err)
		}
		worker, err := relay.New(store, publisher, relay.Config{Owner: "reference-family-cache", BatchSize: 100, Workers: 1, MaxAttempts: 3,
			Backoff: func(int) time.Duration { return 0 }})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION `+schema+`.reference_family_relay_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.cache_confirmed_at IS NOT NULL THEN RAISE EXCEPTION 'fixture confirmation commit failure'; END IF; RETURN NEW; END $$;
CREATE CONSTRAINT TRIGGER reference_family_relay_fault AFTER UPDATE ON `+schema+`.family_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION `+schema+`.reference_family_relay_fault()`); err != nil {
			t.Fatal(err)
		}
		retried := 0
		for next.count(event) == 0 {
			result, err := worker.RunOnce(ctx)
			if err != nil && result.Retried == 0 || result.Claimed == 0 {
				t.Fatal("relay never reached the family event", result, err)
			}
			retried += result.Retried
		}
		if retried != 1 || next.count(event) != 1 {
			t.Fatal("failed confirmation was not scheduled for exactly one retry", retried, next.count(event))
		}
		if got, err := referenceFamilyCacheStatus(ctx, features, event); err != nil || got != pending {
			t.Fatal("failed relay confirmation disclosed progress", got, err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reference_family_relay_fault ON `+schema+`.family_revocations; DROP FUNCTION `+schema+`.reference_family_relay_fault()`); err != nil {
			t.Fatal(err)
		}
		for {
			result, err := worker.RunOnce(ctx)
			if err != nil || result.Published != result.Delivered || result.Retried != 0 {
				t.Fatal("relay retry did not deliver", result, err)
			}
			if result.Claimed == 0 {
				break
			}
		}
		if next.count(event) != 2 {
			t.Fatal("retry did not republish the family event exactly once more", next.count(event))
		}
		if got, err := referenceFamilyCacheStatus(ctx, features, event); err != nil || got != want {
			t.Fatal("relay retry did not confirm the family cache checkpoint", got, err)
		}
		for i, request := range requests {
			if got, err := owner.Get(ctx, request); err != nil || got.Authenticated {
				t.Fatal("relay delivery left a revoked sibling cached", i, err)
			}
			if filled, err := projection.Fill(ctx, stale[i], fillEvidence[i]); err != nil || filled {
				t.Fatal("relay delivery admitted a stale sibling fill", i, err)
			}
		}
		if https.authenticated(t, ctx, successorCookies) {
			t.Fatal("revoked rotated successor still authenticated over HTTPS after relay")
		}
		if got, err := primary.Get(ctx, other); err != nil || !got.Authenticated || !https.authenticated(t, ctx, otherCookies) {
			t.Fatal("relay delivery signed out an unrelated session", err)
		}
		if snapshot() != kept {
			t.Fatal("relay delivery rewrote native sibling snapshot or expiry")
		}
		w.proved = true
		return
	}
	changed := event.Record()
	changed.EventID = "CQkJCQkJCQkJCQkJCQkJCQ"
	foreign, err := identity.NewLifecycleEnvelopeV1(changed)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Apply(ctx, foreign); err == nil || got != (sessionpg.CanonicalSessionCacheProgress{}) {
		t.Fatal("unretained event invalidated graph family", err)
	}
	assertWarm()
	pending := sessionpg.CanonicalSessionCacheProgress{MutationVersion: before.FamilyVersion + 1}
	if got, err := worker.Status(ctx, event); err != nil || got != pending {
		t.Fatal("original graph family capture was not pending", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION `+schema+`.reference_family_cache_commit_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.cache_confirmed_at IS NOT NULL THEN RAISE EXCEPTION 'fixture confirmation commit failure'; END IF; RETURN NEW; END $$;
CREATE CONSTRAINT TRIGGER reference_family_cache_commit_fault AFTER UPDATE ON `+schema+`.family_revocations DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION `+schema+`.reference_family_cache_commit_fault()`); err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Apply(ctx, event); !errors.Is(err, sessionpg.ErrCanonicalSessionCacheOutcomeUnknown) || got != (sessionpg.CanonicalSessionCacheProgress{}) {
		t.Fatal("unknown graph family confirmation disclosed progress", err)
	}
	if got, err := worker.Status(ctx, event); err != nil || got != pending {
		t.Fatal("unknown graph family confirmation lost pending", err)
	}
	for i, request := range requests {
		if got, err := owner.Get(ctx, request); err != nil || got.Authenticated {
			t.Fatal("actual graph family cache effect retained sibling", i, err)
		}
		if filled, err := projection.Fill(ctx, stale[i], fillEvidence[i]); err != nil || filled {
			t.Fatal("original family cache admitted stale sibling fill", i, err)
		}
	}
	if https.authenticated(t, ctx, successorCookies) {
		t.Fatal("revoked rotated successor still authenticated over HTTPS")
	}
	assertOther("after unknown confirmation")
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reference_family_cache_commit_fault ON `+schema+`.family_revocations; DROP FUNCTION `+schema+`.reference_family_cache_commit_fault()`); err != nil {
		t.Fatal(err)
	}
	want := sessionpg.CanonicalSessionCacheProgress{CheckpointVersion: 1, MutationVersion: before.FamilyVersion + 1}
	if got, err := worker.Apply(ctx, event); err != nil || got != want {
		t.Fatal("exact graph family retry did not confirm", err)
	}
	checkpoint, err := projection.Checkpoint(ctx, other)
	if err != nil {
		t.Fatal(err)
	}
	otherEvidence, err := projection.Get(ctx, other)
	if err != nil || !otherEvidence.Authenticated {
		t.Fatal(err)
	}
	reconstructed, err := features.CanonicalSessionFamilyCache()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := reconstructed.Apply(ctx, event); err != nil || got != want {
		t.Fatal("reconstructed exact graph delivery changed confirmation", err)
	}
	if filled, err := projection.Fill(ctx, checkpoint, otherEvidence); err != nil || !filled {
		t.Fatal("confirmed family duplicate fenced unrelated fill", err)
	}
	// The fixture's own successful Fill above writes a new entry, so only
	// admission (not the earlier deadline) is compared from here on.
	if got, err := owner.Get(ctx, other); err != nil || !got.Authenticated {
		t.Fatal("confirmed family duplicate denied the unrelated session", err)
	}
	if got, err := primary.Get(ctx, other); err != nil || !got.Authenticated {
		t.Fatal("family effect changed unrelated primary authority", err)
	}
	if !https.authenticated(t, ctx, otherCookies) {
		t.Fatal("family revocation signed out an unrelated HTTPS session")
	}
	if snapshot() != kept {
		t.Fatal("family cache consumption rewrote native sibling snapshot or expiry")
	}
	retainedSession := *c.Session
	retainedSession.CanonicalFamilyCache = nil
	retainedHTTP := *c.HTTPSession
	retainedHTTP.FamilyReplayRevocation = false
	retainedConfig := c
	retainedConfig.Session = &retainedSession
	retainedConfig.HTTPSession = &retainedHTTP
	retainedStores, retained := composeReferenceAPIKeyGraph(t, retainedConfig, deps, workerConfigs)
	if err := retained.Initialize(ctx); err != nil {
		t.Fatal("retained-off original family history became incompatible", err)
	}
	if handle, err := retained.CanonicalSessionFamilyCache(); err == nil || handle != nil {
		t.Fatal("retained-only family history activated worker")
	}
	if err := retainedStores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := worker.Apply(ctx, event); err == nil || got != (sessionpg.CanonicalSessionCacheProgress{}) {
		t.Fatal("retained family handle survived Close")
	}
	w.proved = true
}
