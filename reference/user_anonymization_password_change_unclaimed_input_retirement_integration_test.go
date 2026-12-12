//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresUserAnonymizationPasswordChangeUnclaimedInputRetirement(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePasswordChangeOutputs: true, anonymizePendingStatus: true,
		anonymizePasswordChangeUnclaimedInput: &referencePasswordChangeUnclaimedInputFixture{},
	}, true)
}

type referencePasswordChangeUnclaimedInputContextKey struct{}
type referencePasswordChangeMappingCommitContextKey struct{}

type referencePasswordChangeUnclaimedInputFixture struct {
	armed, prepared, committed, interrupted atomic.Bool
	lookupArmed, lookupHit, executionHit    atomic.Bool
	original                                identity.CommandID
	request                                 password.CookieChangeRequest
	user                                    identity.UserID
}

func (p *referencePasswordChangeUnclaimedInputFixture) tracePrimary(t *testing.T, ctx context.Context, pool *database.Pool) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: pool.Raw().Config().MaxConns, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Tracer = p
		return nil
	}})
	if err != nil {
		t.Fatal("connect the owned unclaimed password-change preparation transport", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error("close the owned unclaimed password-change preparation transport", err)
		}
	})
	return traced
}

func (p *referencePasswordChangeUnclaimedInputFixture) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	claim := strings.HasPrefix(query.SQL, "INSERT INTO identity.identity_command_id_claims\n(command_id,tenant_id,purpose,fingerprint,")
	if p.lookupArmed.Load() {
		if strings.Contains(query.SQL, "request_preparation_identity,request_preparation_ciphertext FROM identity.request_key_mappings WHERE") {
			p.lookupHit.Store(true)
		}
		if claim {
			p.executionHit.Store(true)
		}
	}
	if !p.armed.Load() {
		return ctx
	}
	if strings.HasPrefix(query.SQL, "INSERT INTO identity.request_key_mappings(") && strings.Contains(query.SQL, "request_preparation_ciphertext") {
		p.prepared.Store(true)
	}
	if p.prepared.Load() && strings.EqualFold(query.SQL, "commit") && !p.committed.Load() {
		return context.WithValue(ctx, referencePasswordChangeMappingCommitContextKey{}, true)
	}
	// change_keyed_service.go commits ResolvePreparedRequestKey before calling
	// ExecutePreparedFeature. Its first execution effect is this claims.go INSERT;
	// cancel before transmission, never the sealed mapping's INSERT or COMMIT.
	if p.committed.Load() && claim && p.interrupted.CompareAndSwap(false, true) {
		stopped, cancel := context.WithCancel(ctx)
		cancel()
		return stopped
	}
	return ctx
}

func (p *referencePasswordChangeUnclaimedInputFixture) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryEndData) {
	if committed, _ := ctx.Value(referencePasswordChangeMappingCommitContextKey{}).(bool); committed && query.Err == nil {
		p.committed.Store(true)
	}
}

func (p *referencePasswordChangeUnclaimedInputFixture) installHistory(t *testing.T, ctx context.Context, f liveStores, stores reference.StoreSet, features reference.FeatureSet) {
	t.Helper()
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("unclaimed retirement initialized without its native permanent-refusal prerequisite")
	}
	source, err := stores.UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationSource(ctx)
	if err != nil {
		t.Fatal("load the selected native unclaimed password-change retirement history", err)
	}
	installReferencePhoneHistoricalInputHistory(t, ctx, f, source, reference.UserAnonymizationPasswordChangeUnclaimedInputRetirementMigrationNamespace)
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("selected discovery initialized without its native writer fence and index")
	}
	discovery, err := stores.UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationSource(ctx)
	if err != nil {
		t.Fatal("load selected native discovery history", err)
	}
	installReferencePhoneHistoricalInputHistory(t, ctx, f, discovery, reference.UserAnonymizationPasswordChangeUnclaimedInputDiscoveryMigrationNamespace)
}

func (p *referencePasswordChangeUnclaimedInputFixture) prepare(t *testing.T, ctx context.Context, f liveStores, owner password.CookieChangeService, request password.CookieChangeRequest, user identity.UserID) {
	t.Helper()
	key, err := identity.NewIdempotencyKey([]byte("reference-anonymization-unclaimed-password-change"))
	if err != nil {
		t.Fatal(err)
	}
	request.Request.IdempotencyKey = key
	p.armed.Store(true)
	result, interrupted := owner.Change(ctx, request)
	p.armed.Store(false)
	if interrupted == nil || result.CommandID == "" || result.Outcome == identity.CommitOutcomeCommitted ||
		result.CredentialVersion != 0 || result.AuthorityInvalidated || !p.prepared.Load() || !p.committed.Load() || !p.interrupted.Load() {
		t.Fatal("genuine verified change did not stop after sealed mapping commit and before execution claim")
	}
	p.original, p.user = result.CommandID, user
	p.request = request
	// Password is borrowed and destroyed by the existing verification fixture.
	// A delayed exact retry reconstructs only this same synthetic submitted value.
	p.request.Request.Password = primitive.Secret{}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(p.original))
	if err != nil || len(command) != 16 {
		t.Fatal("interrupted genuine change lost its canonical original command ID")
	}
	var sealed, unclaimed bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 m.actor_id=$3 AND m.actor_kind='user' AND m.method='POST'
 AND octet_length(m.request_preparation_identity)>0 AND octet_length(m.request_preparation_ciphertext)>0
 AND m.request_preparation_erased_by IS NULL,
 NOT EXISTS(SELECT 1 FROM identity.identity_command_id_claims c WHERE c.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.credential_replacements r WHERE r.tenant_id=m.tenant_id AND r.command_id=$4)
 AND NOT EXISTS(SELECT 1 FROM identity_password.replacements r WHERE r.command_id=m.command_id)
 FROM identity.request_key_mappings m
 WHERE m.tenant_id=$1 AND m.route_id='identity.password.change' AND m.command_id=$2`,
		string(request.Request.TenantID), command, string(user), string(p.original)).Scan(&sealed, &unclaimed); err != nil || !sealed || !unclaimed {
		t.Fatal("public change did not leave its genuine sealed target input without a global claim, journal or replacement", err)
	}
}

func (p *referencePasswordChangeUnclaimedInputFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, committed referenceAnonymizationPasswordChangeOutput, admitted identity.CommandResult) {
	t.Helper()
	receipt := admitted.UserAnonymize
	if p.original == "" || p.original == committed.original.CommandID || receipt == nil || !receipt.LegalHold ||
		receipt.Status != identity.RevocationPending || admitted.Outcome != identity.CommitOutcomeCommitted ||
		p.user != admitted.Binding.UserID || p.user != committed.query.UserID || admitted.Binding.ActorID == identity.ActorID(p.user) {
		t.Fatal("unclaimed retirement requires its genuine original and the distinct actor's real held pending Password cascade")
	}
	worker, err := features.UserAnonymizationPasswordChangeUnclaimedInputs()
	if err != nil || worker == nil {
		t.Fatal("selected Reference unclaimed password-change retirement unavailable", err)
	}
	scope := kernel.UserAnonymizeCascadeScope{TenantID: admitted.Binding.TenantID, UserID: admitted.Binding.UserID,
		CascadeID: receipt.CascadeID, Generation: receipt.Generation}
	before := p.observe(t, ctx, f, admitted)
	if !before.present || before.marked || before.retired || before.exactMarker || !before.noExecution {
		t.Fatal("the genuine unclaimed input must remain sealed and unretired before exact dispatch")
	}
	held := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	page, err := worker.Discover(ctx, scope, "", 1)
	if err != nil || !page.Held || page.More || page.NextAfter != "" || len(page.Originals) != 0 {
		t.Fatal("held discovery released original identifiers or progressed", err)
	}
	for range 2 {
		got, err := worker.Retire(ctx, scope, p.original)
		if err != nil || got != kernel.UserAnonymizePasswordChangeUnclaimedInputRetirementHeld ||
			p.observe(t, ctx, f, admitted) != before || observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != held {
			t.Fatal("held exact retirement changed sealed input, refusal custody or the pending account", err)
		}
		committed.assertRecovery(t, ctx, features)
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	held.holdVersion++
	if observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != held {
		t.Fatal("releasing the genuine target hold changed the original pending cascade")
	}
	before = p.observe(t, ctx, f, admitted)
	var originals []identity.CommandID
	var cursor identity.CommandID
	for pageNo := range 3 {
		page, err := worker.Discover(ctx, scope, cursor, 1)
		if err != nil || page.Held || len(page.Originals) > 1 {
			t.Fatal("discover admitted unclaimed changes by a bounded page", err)
		}
		originals = append(originals, page.Originals...)
		if !page.More {
			if page.NextAfter != "" {
				t.Fatal("exhausted discovery returned a continuation")
			}
			break
		}
		if pageNo == 2 || page.NextAfter == "" || page.NextAfter == cursor {
			t.Fatal("discovery did not advance over the committed neighbor")
		}
		cursor = page.NextAfter
	}
	if len(originals) != 1 || originals[0] != p.original || p.observe(t, ctx, f, admitted) != before {
		t.Fatal("discovery omitted the genuine original, released a neighbor, or changed custody")
	}
	got, err := worker.Retire(ctx, scope, originals[0])
	if err != nil || got != kernel.UserAnonymizePasswordChangeUnclaimedInputRetirementStaged {
		t.Fatal("Reference did not commit exact original unclaimed password-change retirement", err)
	}
	after := p.observe(t, ctx, f, admitted)
	want := before
	want.present, want.marked, want.retired, want.exactMarker = false, true, true, true
	want.input = after.input
	if after != want || after.input == before.input || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != held {
		t.Fatal("exact retirement changed another input, execution, replacement, consumer acknowledgement or pending lifecycle")
	}
	page, err = worker.Discover(ctx, scope, "", 16)
	if err != nil || page.Held || page.More || page.NextAfter != "" || len(page.Originals) != 0 || p.observe(t, ctx, f, admitted) != after {
		t.Fatal("already retired input was rediscovered or observation changed custody", err)
	}
	owner, err := features.CookiePasswordChange()
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		p.assertDelayedRefusal(t, ctx, owner)
		if p.observe(t, ctx, f, admitted) != after || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != held {
			t.Fatal("delayed same-key public lookup revived the original or changed retained custody")
		}
	}
	reopened, err := features.UserAnonymizationPasswordChangeUnclaimedInputs()
	if err != nil || reopened == nil {
		t.Fatal("reopen the selected exact-original retirement worker", err)
	}
	for range 2 {
		got, err := reopened.Retire(ctx, scope, p.original)
		if err != nil || got != kernel.UserAnonymizePasswordChangeUnclaimedInputRetirementStaged ||
			p.observe(t, ctx, f, admitted) != after || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != held {
			t.Fatal("exact retirement retry lost immutable refusal or changed Password acknowledgement and pending lifecycle", err)
		}
		committed.assertRecovery(t, ctx, features)
	}
	p.assertDelayedRefusal(t, ctx, owner)
	if p.observe(t, ctx, f, admitted) != after || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != held {
		t.Fatal("same-key lookup after exact retirement retries changed permanent refusal or pending custody")
	}
}

func (p *referencePasswordChangeUnclaimedInputFixture) assertDelayedRefusal(t *testing.T, ctx context.Context, owner password.CookieChangeService) {
	t.Helper()
	secret, err := primitive.NewSecret([]byte(referenceAnonymizationChangedPassword))
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	request := p.request
	request.Request.Password = secret
	p.lookupHit.Store(false)
	p.executionHit.Store(false)
	p.lookupArmed.Store(true)
	result, err := owner.Change(ctx, request)
	p.lookupArmed.Store(false)
	if !errors.As(err, new(identity.ConflictError)) || result.CommandID != "" || result.Outcome != identity.CommitOutcomeConflict ||
		result.CredentialVersion != 0 || result.AuthorityInvalidated || !p.lookupHit.Load() || p.executionHit.Load() {
		t.Fatal("delayed exact same-key public lookup did not refuse erased original input before execution")
	}
}

type referencePasswordChangeUnclaimedInputSnapshot struct {
	present, marked, retired, exactMarker, noExecution bool
	retained, input                                    string
}

func (p *referencePasswordChangeUnclaimedInputFixture) observe(t *testing.T, ctx context.Context, f liveStores, admitted identity.CommandResult) referencePasswordChangeUnclaimedInputSnapshot {
	t.Helper()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(p.original))
	if err != nil || len(command) != 16 {
		t.Fatal("exact original unclaimed password-change command is unavailable")
	}
	var got referencePasswordChangeUnclaimedInputSnapshot
	// Only opaque digests, presence and exact-admission predicates leave the
	// disposable database. All other inputs, generated outputs and native effects
	// remain in the retained digest; only this input and its new refusal may differ.
	if err := f.pool.Raw().QueryRow(ctx, referencePasswordChangeUnclaimedInputCustodySQL,
		string(admitted.Binding.TenantID), command, string(p.original), string(admitted.Binding.UserID),
		string(admitted.UserAnonymize.CascadeID), strconv.FormatUint(admitted.UserAnonymize.Generation, 10)).Scan(
		&got.present, &got.marked, &got.retired, &got.exactMarker, &got.noExecution, &got.retained, &got.input); err != nil ||
		len(got.retained) != 64 || len(got.input) != 64 {
		t.Fatal("observe the exact genuine unclaimed input and unchanged native custody", err)
	}
	return got
}

const referencePasswordChangeUnclaimedInputCustodySQL = `SELECT
 m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by IS NOT NULL,
 COALESCE(k.retired,false),COALESCE(k.retired AND k.password_change_preparation_retired_by=a.command_key
 AND m.request_preparation_erased_by=a.command_key,false),
 NOT EXISTS(SELECT 1 FROM identity.commands j WHERE j.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.credential_replacements r WHERE r.tenant_id=$1 AND r.command_id=$3)
 AND NOT EXISTS(SELECT 1 FROM identity_password.replacements r WHERE r.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.user_anonymize_consumer_applications c
 WHERE (c.tenant_id,c.cascade_id,c.generation)=(a.tenant_id,a.cascade_id,a.generation)),
 encode(sha256(convert_to(jsonb_build_object(
 'mapping',to_jsonb(m)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'],
 'other_inputs',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity.request_key_mappings r WHERE r.tenant_id=$1 AND r.command_id<>$2),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id<>$2),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j WHERE j.tenant_id=$1),
 'kernel_replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity.credential_replacements r WHERE r.tenant_id=$1),
 'native_replacements',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity_password.replacements r WHERE r.tenant_id=$1),
 'proofs',(SELECT jsonb_agg(to_jsonb(p) ORDER BY to_jsonb(p)::text) FROM identity_password.reauthentication_records p WHERE p.tenant_id=$1),
 'credential_references',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.user_id,c.credential_id) FROM identity.credential_references c WHERE c.tenant_id=$1),
 'credentials',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.user_id,p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM identity.user_anonymize_consumers c WHERE c.tenant_id=$1),
 'applications',(SELECT jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text) FROM identity.user_anonymize_consumer_applications c WHERE c.tenant_id=$1),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a WHERE a.tenant_id=$1),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.tenant_id=$1)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(k),m.request_preparation_ciphertext,m.request_preparation_erased_by)::text,'UTF8')),'hex')
 FROM identity.request_key_mappings m
 LEFT JOIN identity.identity_command_id_claims k USING(command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=m.tenant_id AND a.user_id=$4 AND a.cascade_id=$5 AND a.generation=$6::text::numeric
 WHERE m.tenant_id=$1 AND m.command_id=$2 AND m.route_id='identity.password.change'
 AND m.actor_kind='user' AND m.actor_id=$4 AND m.method='POST'`
