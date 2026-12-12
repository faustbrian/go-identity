//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationdb "github.com/faustbrian/go-migrations/v3/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestReferencePostgresUserAnonymizationPhoneResetRequestHistoricalInput(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, phoneEnrollment: true, phonePassword: true, phoneTOTP: true,
		phonePasswordReset: true, mfaEnrollment: true, passkey: true, passkeyTOTP: true, passkeySessionHTTP: true,
		userAnonymization: true, anonymizePhoneResetCompletionOutputs: true, anonymizePendingStatus: true,
		phoneResetRequestOutputs: &referencePhoneResetRequestOutputFixture{
			includeInputs: true, historical: &referencePhoneResetRequestHistoricalInputFixture{},
		},
	}, true)
}

type referencePhoneResetRequestHistoricalInputContextKey struct{}

type referencePhoneResetRequestHistoricalInputFixture struct {
	armed, prepared, hit atomic.Bool
	discovery            bool
	config               reference.StoreConfiguration
	dependencies         reference.ReferenceDependencies
	workerConfigs        []deliverypg.WorkerConfig
	original             identity.CommandID
}

func (p *referencePhoneResetRequestHistoricalInputFixture) capture(c reference.StoreConfiguration, dependencies reference.ReferenceDependencies, workers []deliverypg.WorkerConfig) {
	p.config, p.dependencies = c, dependencies
	p.workerConfigs = append([]deliverypg.WorkerConfig(nil), workers...)
}

func (p *referencePhoneResetRequestHistoricalInputFixture) tracePrimary(t *testing.T, ctx context.Context, pool *database.Pool) *database.Pool {
	t.Helper()
	traced, err := database.Connect(ctx, database.Config{DSN: pool.Raw().Config().ConnConfig.ConnString(), MaxConns: pool.Raw().Config().MaxConns, Configure: func(c *database.PoolConfig) error {
		c.ConnConfig.Tracer = p
		return nil
	}})
	if err != nil {
		t.Fatal("connect the owned historical phone preparation transport", err)
	}
	t.Cleanup(func() {
		bounded, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := traced.Close(bounded); err != nil {
			t.Error("close the owned historical phone preparation transport", err)
		}
	})
	return traced
}

func (p *referencePhoneResetRequestHistoricalInputFixture) TraceQueryStart(ctx context.Context, _ *pgx.Conn, query pgx.TraceQueryStartData) context.Context {
	if p.armed.Load() {
		if strings.Contains(query.SQL, "INSERT INTO identity.request_key_mappings(") && strings.Contains(query.SQL, "request_preparation_ciphertext") {
			p.prepared.Store(true)
		}
		// RequestPasswordReset commits its genuine sealed mapping before its
		// first ObserveCommandAdmission read (password/postgres/phone_reset_service.go).
		// Interrupt that read before transmission, never preparation or COMMIT.
		if p.prepared.Load() && strings.Contains(query.SQL, "FROM identity.identity_command_id_claims c LEFT JOIN identity.commands j\nON j.command_id=c.command_id") && p.hit.CompareAndSwap(false, true) {
			read, cancel := context.WithCancel(ctx)
			cancel()
			return read
		}
	}
	return ctx
}

func (*referencePhoneResetRequestHistoricalInputFixture) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func (p *referencePhoneResetRequestHistoricalInputFixture) prepare(t *testing.T, ctx context.Context, f liveStores,
	start func(string) (sessionhttp.PreAuthResponse, []*http.Cookie),
	call func(string, any, string, []*http.Cookie) (*http.Response, []byte),
) {
	t.Helper()
	if p.config.PhonePasswordReset == nil || p.config.PhonePasswordReset.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance {
		t.Fatal("historical input must be prepared by the actual pre-provenance writer")
	}
	p.prepareSealedInput(t, ctx, f, start, call, "historical-phone-reset-input")
}

func (p *referencePhoneResetRequestHistoricalInputFixture) prepareSealedInput(t *testing.T, ctx context.Context, f liveStores,
	start func(string) (sessionhttp.PreAuthResponse, []*http.Cookie),
	call func(string, any, string, []*http.Cookie) (*http.Response, []byte), requestKey string,
) {
	t.Helper()
	flow, browser := start("phone-reset")
	attempt, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	issuance, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	p.armed.Store(true)
	call("/v1/phone/password-reset-request", map[string]any{
		"commandID": attempt, "riskIssuanceCommandID": issuance,
		"flowID": flow.FlowID, "number": "+12025550123",
	}, requestKey, browser)
	p.armed.Store(false)
	if !p.prepared.Load() || !p.hit.Load() {
		t.Fatal("historical fixture did not interrupt the mapping-following native admission read")
	}
	var command string
	var genuine bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT translate(rtrim(encode(m.command_id,'base64'),'='),'+/','-_'),
 m.actor_kind='service-account' AND m.actor_id='AAAAAAAAAAAAAAAAAAAAAw' AND m.method='POST'
 AND m.request_preparation_identity IS NOT NULL AND octet_length(m.request_preparation_ciphertext)>0
 AND NOT EXISTS(SELECT 1 FROM identity.identity_command_id_claims c WHERE c.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.commands c WHERE c.command_id=m.command_id)
 AND NOT EXISTS(SELECT 1 FROM identity.delivery_intents d WHERE d.command_id=m.command_id)
 FROM identity.request_key_mappings m
 WHERE m.tenant_id=$1 AND m.route_id='identity.phone.password-reset-request'`, otpTenant).Scan(&command, &genuine); err != nil || !genuine {
		t.Fatal("transport interruption lost genuine unclaimed sealed preparation or admitted execution", err)
	}
	p.original, err = identity.ParseCommandID(command)
	if err != nil {
		t.Fatal("historical preparation lost its canonical original command ID", err)
	}
}

func (p *referencePhoneResetRequestHistoricalInputFixture) prove(t *testing.T, ctx context.Context, f liveStores, legacy reference.FeatureSet, scope kernel.UserAnonymizeCascadeScope) {
	t.Helper()
	if worker, err := legacy.UserAnonymizationPhoneResetRequestHistoricalInputs(); worker != nil || !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("default-off Reference graph exposed historical input retirement", err)
	}
	if p.original == "" {
		t.Fatal("historical retirement requires the original genuine legacy preparation")
	}
	modern := *p.config.PhonePasswordReset
	modern.Request.RequestKeys.PhonePasswordResetRequestPreparationProvenance = true
	configuration := p.config
	configuration.PhonePasswordReset = &modern
	_, stores, features, _ := composeReferencePasswordPrivacyCutover(t, configuration, p.dependencies, p.workerConfigs, func(selected *reference.UserAnonymizationConfiguration) {
		selected.EnablePhonePasswordResetRequestHistoricalInputRetirement = true
	})
	if err := features.Initialize(ctx); err == nil {
		t.Fatal("historical retirement initialized before its native cutoff and refusal guards")
	}
	planned, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: []reference.ModuleID{"identity/postgres"}})
	if err != nil {
		t.Fatal("plan modern phone preparation provenance while retaining the legacy input", err)
	}
	request := reference.ReferenceMigrationApplyRequest{
		CommandID: enterpriseCommand(t), IdempotencyKey: enterpriseKey(t, "phone-historical-provenance-history"), Plan: planned.Plan,
	}
	if result, err := stores.ReferenceMigrationApply(ctx, request); err != nil || result.Result.State() != reference.MigrationApplied {
		t.Fatal("install modern phone preparation provenance without rewriting the legacy input", err)
	}
	source, err := stores.UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationSource(ctx)
	if err != nil {
		t.Fatal(err)
	}
	installReferencePhoneHistoricalInputHistory(t, ctx, f, source, reference.UserAnonymizationPhoneResetRequestHistoricalInputRetirementMigrationNamespace)
	if err := features.Initialize(ctx); err != nil {
		t.Fatal("initialize selected historical phone request retirement", err)
	}
	worker, err := features.UserAnonymizationPhoneResetRequestHistoricalInputs()
	if err != nil || worker == nil {
		t.Fatal("selected historical phone request retirement unavailable", err)
	}
	if p.discovery {
		p.proveDiscovery(t, ctx, f, features, scope)
		return
	}
	key, err := base64.RawURLEncoding.Strict().DecodeString(string(p.original))
	if err != nil || len(key) != 16 {
		t.Fatal("historical preparation requires its original exact native command ID", err)
	}
	observe := func() referencePhoneHistoricalInputSnapshot {
		t.Helper()
		var got referencePhoneHistoricalInputSnapshot
		if err := f.pool.Raw().QueryRow(ctx, referencePhoneHistoricalInputCustodySQL,
			string(scope.TenantID), key, string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).
			Scan(&got.present, &got.marked, &got.retired, &got.exactMarker, &got.noJournal, &got.noDelivery, &got.pending, &got.retained, &got.input); err != nil || len(got.retained) != 64 || len(got.input) != 64 {
			t.Fatal("observe exact historical preparation and native retirement custody", err)
		}
		return got
	}
	before := observe()
	if !before.present || before.marked || before.retired || before.exactMarker || !before.noJournal || !before.noDelivery || !before.pending {
		t.Fatal("historical witness did not retain the genuine unclaimed legacy input and pending account")
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, true)
	heldAdmission := observeReferenceSignupOutputAdmission(t, ctx, f, scope, true)
	held := observe()
	for range 2 {
		got, err := worker.Retire(ctx, scope, p.original)
		if err != nil || got != kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementHeld || observe() != held || observeReferenceSignupOutputAdmission(t, ctx, f, scope, true) != heldAdmission {
			t.Fatal("held exact historical retirement changed sealed input, refusal custody or account admission", err)
		}
	}
	setReferenceResetCompletionOutputHold(t, ctx, f, scope, false)
	pending := observeReferenceSignupOutputAdmission(t, ctx, f, scope, false)
	before = observe()
	got, err := worker.Retire(ctx, scope, p.original)
	if err != nil || got != kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged {
		t.Fatal("Reference did not commit exact original historical input retirement", err)
	}
	after := observe()
	want := before
	want.present, want.marked, want.retired, want.exactMarker = false, true, true, true
	want.input = after.input
	if after != want || after.input == before.input || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
		t.Fatal("historical retirement changed another input, execution, delivery, Password acknowledgement or pending lifecycle")
	}
	reopened, err := features.UserAnonymizationPhoneResetRequestHistoricalInputs()
	if err != nil || reopened == nil {
		t.Fatal("reopen exact historical phone input worker", err)
	}
	for range 2 {
		got, err := reopened.Retire(ctx, scope, p.original)
		if err != nil || got != kernel.UserAnonymizePhoneResetRequestHistoricalInputRetirementStaged || observe() != after || observeReferenceSignupOutputAdmission(t, ctx, f, scope, false) != pending {
			t.Fatal("exact historical retry lost its durable native marker or changed retained custody", err)
		}
	}
}

func installReferencePhoneHistoricalInputHistory(t *testing.T, ctx context.Context, f liveStores, source migrations.Source, namespace string) {
	t.Helper()
	db := stdlib.OpenDBFromPool(f.pool.Raw())
	defer db.Close()
	backend, err := migrationdb.New(db)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := backend.ForNamespace(namespace)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(source, ledger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(ctx); err != nil {
		t.Fatal("install the exact native historical phone input prerequisite", err)
	}
}

type referencePhoneHistoricalInputSnapshot struct {
	present, marked, retired, exactMarker bool
	noJournal, noDelivery, pending        bool
	retained, input                       string
}

// Only opaque digests, presence and exact-marker predicates leave PostgreSQL.
// The retained digest includes every other input and all command/delivery rows;
// only this original's encrypted input and new global refusal are excluded.
const referencePhoneHistoricalInputCustodySQL = `SELECT
 m.request_preparation_ciphertext IS NOT NULL,m.request_preparation_erased_by IS NOT NULL,
 COALESCE(k.retired,false),COALESCE(k.retired AND k.phone_reset_request_preparation_retired_by=a.command_key
 AND m.request_preparation_erased_by=a.command_key,false),
 NOT EXISTS(SELECT 1 FROM identity.commands j WHERE j.command_id=m.command_id),
 NOT EXISTS(SELECT 1 FROM identity.delivery_intents d WHERE d.command_id=m.command_id),
 u.status='suspended' AND u.privacy_disposition='anonymization-pending' AND a.state='pending'
 AND EXISTS(SELECT 1 FROM identity.user_anonymize_consumers c WHERE (c.tenant_id,c.cascade_id,c.generation)=(a.tenant_id,a.cascade_id,a.generation)
 AND c.consumer_id='identity/password'),
 encode(sha256(convert_to(jsonb_build_object(
 'mapping',to_jsonb(m)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'],
 'other_inputs',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.command_id) FROM identity.request_key_mappings r WHERE r.tenant_id=$1 AND r.command_id<>$2),
 'claims',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.command_id) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id<>$2),
 'commands',(SELECT jsonb_agg(to_jsonb(j) ORDER BY j.command_id) FROM identity.commands j WHERE j.tenant_id=$1),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.effect_id) FROM identity.delivery_intents d WHERE d.tenant_id=$1),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY g.capability_id) FROM public.capability_identity_one_use g WHERE g.tenant_id=$1),
 'otp',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.challenge_id) FROM otp_store.challenges o WHERE o.tenant_id=$1),
 'password',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.user_id,p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1),
 'consumers',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.consumer_id) FROM identity.user_anonymize_consumers c WHERE c.tenant_id=$1)
 )::text,'UTF8')),'hex'),
 encode(sha256(convert_to(jsonb_build_array(to_jsonb(k),m.request_preparation_ciphertext,m.request_preparation_erased_by)::text,'UTF8')),'hex')
 FROM identity.request_key_mappings m
 LEFT JOIN identity.identity_command_id_claims k USING(command_id)
 JOIN identity.user_anonymize_cascades a ON a.tenant_id=m.tenant_id AND a.user_id=$3 AND a.cascade_id=$4 AND a.generation=$5::text::numeric
 JOIN identity.users u ON (u.tenant_id,u.user_id)=(a.tenant_id,a.user_id)
 WHERE m.tenant_id=$1 AND m.command_id=$2 AND m.route_id='identity.phone.password-reset-request'
 AND m.phone_reset_request_preparation_subject_id IS NULL`
