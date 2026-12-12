//go:build integration

package passwordpostgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	issuerpg "github.com/faustbrian/go-capability/postgres/identity"
	identity "github.com/faustbrian/go-identity"
	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/phone"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/risk"
	migrations "github.com/faustbrian/go-migrations/v3"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/jackc/pgx/v5"
)

func TestNativePhonePasswordRecoveryKeyedRequestInputErasure(t *testing.T) {
	testNativePhonePasswordRecoveryRequest(t, false, phoneResetAnonymizationInputPendingProfile)
}

func testNativePhoneResetRequestInputErasure(t *testing.T, ctx context.Context, pool *database.Pool, fresh func() *PhonePasswordResetRequestService, screening password.HashPreparationConfig, crypto *envelope.Service, scope kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection, request phone.PasswordResetRequestRequest, original phone.PasswordResetRequestResult, assertDenied, assertLive func()) {
	t.Helper()
	index, err := fs.ReadFile(issuerpg.PhoneResetDeliveryIndexMigrations(), "001_phone_password_reset_origins.sql")
	if err != nil {
		t.Fatal("load the exact producer-owned phone reset origin prerequisite", err)
	}
	if _, err := pool.Raw().Exec(ctx, string(index)); err != nil {
		t.Fatal("install the exact producer-owned phone reset origin prerequisite", err)
	}
	input := kernel.RequestKeyPreparationMigrationSource{Base: kernel.RequestKeyMigrationSource{Base: kernel.MigrationSource{}, Version: 13}, Version: 14}
	shared := kernel.SCIMStandalonePreparationDispositionMigrationSource{Base: input, Version: 506, ValidationVersion: 507}
	prior := kernel.UserAnonymizePasswordChangeInputMigrationSource{Base: shared, Version: 508}
	signup := kernel.UserAnonymizeSignupInputMigrationSource{Base: prior, Version: 509}
	for _, source := range []migrations.Source{signup, kernel.UserAnonymizePhoneResetRequestInputMigrationSource{Version: 510}} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load the native input disposition suffix without rewriting original history", err)
		}
		for _, step := range history {
			if step.Version() < 506 {
				continue
			}
			func() {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install selected native input disposition history", step.Name(), err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}()
		}
	}

	a := newNativePhoneResetRequestInputAcceptance(t, ctx, pool, fresh, screening, crypto, scope, pin, request, original, assertDenied, assertLive)
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := pool.Raw().Exec(cleanup, `DROP TABLE public.identity_test_phone_reset_request_input_custody`); err != nil {
			t.Error("remove disposable phone request input custody comparison", err)
		}
	}()
	config := fresh().read().primary.c.Repository
	testNativePhoneResetRequestInputOrigins(t, ctx, pool, config, scope, pin, original.CommandID, true)
	selection := kernel.UserAnonymizePhoneResetRequestInputSelection{Contract: pin.Contract, RetentionPolicyVersion: pin.RetentionPolicyVersion}
	stage := func(commit bool, want kernel.UserAnonymizePhoneResetRequestInputStatus) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		result, err := kernel.StageUserAnonymizePhoneResetRequestInputErasure(ctx, tx, scope, selection, original.CommandID)
		if err != nil || result.Status != want {
			t.Fatal("genuine original phone input did not retain the expected native disposition", err)
		}
		held := want == kernel.UserAnonymizePhoneResetRequestInputHeld
		a.assertPendingAdmission(tx, held)
		if held {
			a.assertRetained(tx)
		} else {
			a.assertErased(tx)
		}
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	stage(true, kernel.UserAnonymizePhoneResetRequestInputHeld)
	a.assertSafeReceipt()
	a.assertRetained(pool.Raw())
	released, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2 AND legal_hold`, string(scope.TenantID), string(scope.UserID))
	if err != nil || released.RowsAffected() != 1 {
		t.Fatal("release only the exact pending fixture's current legal hold", err)
	}
	testNativePhoneResetRequestInputOrigins(t, ctx, pool, config, scope, pin, original.CommandID, false)
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil || len(raw) != 16 {
		t.Fatal("read the genuine original for the bounded input-origin probe", err)
	}
	probePhoneResetRequestInputOriginPlans(t, ctx, pool, scope, raw)
	stage(false, kernel.UserAnonymizePhoneResetRequestInputStaged)
	a.assertSafeReceipt()
	a.assertRetained(pool.Raw())

	// A stopped worker must preserve the rolled-back original, and retry the
	// same pending scope and original rather than minting another disposition.
	func() {
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		stopped, stop := context.WithCancel(ctx)
		stop()
		result, err := kernel.StageUserAnonymizePhoneResetRequestInputErasure(stopped, tx, scope, selection, original.CommandID)
		if !errors.Is(err, context.Canceled) || result != (kernel.UserAnonymizePhoneResetRequestInputResult{}) {
			t.Fatal("stopped phone input worker returned progress instead of a retryable cancellation", err)
		}
		a.assertRetained(tx)
	}()
	a.assertRetained(pool.Raw())
	changed, err := request.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	changed.Device = "different-browser"
	alternate, err := phone.NewPasswordResetRequestRequest(changed)
	if err != nil {
		t.Fatal("construct valid changed request intent while retaining the genuine original key", err)
	}
	for range 2 {
		stage(true, kernel.UserAnonymizePhoneResetRequestInputStaged)
		testNativePhoneResetRequestInputOrigins(t, ctx, pool, config, scope, pin, original.CommandID, false)
		a.assertSafeReceipt()
		a.assertErased(pool.Raw())
		denied, err := fresh().RequestPasswordReset(ctx, alternate)
		a.assertErased(pool.Raw())
		if !errors.As(err, new(identity.ConflictError)) || denied != (phone.PasswordResetRequestResult{}) {
			t.Fatal("changed original keyed intent returned a receipt after input disposal instead of typed conflict", err)
		}
		replayed, err := fresh().RequestPasswordReset(ctx, request)
		a.assertErased(pool.Raw())
		if err != nil || replayed != original {
			t.Fatal("exact original keyed request lost its safe committed receipt after input disposal", err)
		}
		a.assertSafeReceipt()
		a.assertErased(pool.Raw())
	}
}

// Every phase observes the actual native owner; only opaque comparison hashes
// and disposition predicates leave the disposable fixture database.
type nativePhoneResetRequestInputAcceptance struct {
	t              *testing.T
	ctx            context.Context
	scope          kernel.UserAnonymizeCascadeScope
	pin            UserAnonymizeMaterialSelection
	marker         []byte
	snapshotSQL    string
	args           []any
	recover        func() (phone.PasswordResetRequestResult, error)
	original       phone.PasswordResetRequestResult
	screeningCalls *int
	assertDenied   func()
	assertLive     func()
}

func newNativePhoneResetRequestInputAcceptance(t *testing.T, ctx context.Context, pool *database.Pool, fresh func() *PhonePasswordResetRequestService, screening password.HashPreparationConfig, crypto *envelope.Service, scope kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection, request phone.PasswordResetRequestRequest, original phone.PasswordResetRequestResult, assertDenied, assertLive func()) *nativePhoneResetRequestInputAcceptance {
	t.Helper()
	input, err := request.Bindings()
	if err != nil || original.Outcome != identity.CommitOutcomeCommitted || original.CommandID == "" {
		t.Fatal("phone input disposal requires the genuine original committed keyed request", err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil || len(command) != 16 || input.TenantID != scope.TenantID {
		t.Fatal("phone input disposal lost the original native command scope", err)
	}
	_, flowID, _, err := input.Flow.Bindings()
	if err != nil {
		t.Fatal("phone input disposal lost the genuine original browser", err)
	}

	// This is the real public recovery composition, including its real verifier.
	// Recovery receives only exact history and authorization, never input secrets.
	base := signupScreeningPolicy(t)
	var profiles []risk.Profile
	for _, action := range []risk.Action{"identity.password.signin", "identity.password.change", "identity.admin.user-ban", "identity.session.get"} {
		admitted, err := base.Admit(action)
		if err != nil {
			t.Fatal(err)
		}
		profiles = append(profiles, admitted.Profile)
	}
	policy, err := risk.NewPolicy(risk.PolicyConfig{Version: 3, Profiles: profiles, HIBP: risk.HIBPPolicy{CacheTTL: time.Hour, Operations: []risk.Action{"identity.phone.password-reset-complete"}}, Limits: risk.VelocityLimits{MaxDimensions: 4, MaxCounters: 16, MaxWindow: time.Hour, MaxLimit: 120, KeyBytes: 64, RetryAfterMax: time.Hour}})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := mfapg.NewPhoneRecoveryTOTPVerifier(crypto, [32]byte{230}, 1)
	if err != nil {
		t.Fatal(err)
	}
	screeningCalls := 0
	screening.Policy = policy
	screening.Collect = func(context.Context, risk.Context, primitive.Secret) ([]risk.Signal, error) {
		screeningCalls++
		return nil, password.ErrPasswordWork
	}
	query := identity.RecoveryQuery{CommandID: original.CommandID, TenantID: scope.TenantID, UserID: scope.UserID,
		RecordID: string(original.CommandID), ActorID: identity.ActorID(input.Caller.Request.Subject.ID),
		ActorKind: input.Caller.Request.Subject.Kind, OperationID: phoneResetRequestOperation().OperationID}
	caller := input.Caller.Clone()
	caller.Request.Resource.ID = authorization.ResourceID(scope.UserID)
	recoverOriginal := func() (phone.PasswordResetRequestResult, error) {
		service, err := NewPhonePasswordResetService(fresh(), PhonePasswordResetCompletionConfig{
			ConfigurationID: "phone-reset-request-input-recovery-v1", AttemptKeyVersion: 1, TOTP: verifier, Screening: screening,
		})
		if err != nil {
			t.Fatal("construct genuine public phone input receipt recovery", err)
		}
		return service.RecoverPasswordResetRequest(ctx, query, caller)
	}

	native := fresh().read()
	tables := strings.NewReplacer(
		"@browser@", pgx.Identifier{native.primary.c.Session.Schema, "preauth_transactions"}.Sanitize(),
		"@risk@", pgx.Identifier{native.c.Risk.Store.Schema, "issued_evidence"}.Sanitize(),
		"@risk_windows@", pgx.Identifier{native.c.Risk.Store.Schema, "durable_counter_windows"}.Sanitize(),
		"@risk_attempts@", pgx.Identifier{native.c.Risk.Store.Schema, "durable_counter_attempts"}.Sanitize(),
	)
	a := &nativePhoneResetRequestInputAcceptance{
		t: t, ctx: ctx, scope: scope, pin: pin,
		snapshotSQL: tables.Replace(nativePhoneResetRequestInputCustodySQL),
		args:        []any{string(scope.TenantID), command, string(scope.UserID), flowID},
		recover:     recoverOriginal, original: original, screeningCalls: &screeningCalls,
		assertDenied: assertDenied, assertLive: assertLive,
	}
	tx, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: pin.Contract, RetentionPolicyVersion: pin.RetentionPolicyVersion,
	})
	if err != nil || !admission.Held {
		t.Fatal("phone input proof requires the genuine matching held pending admission", err)
	}
	a.marker, err = base64.RawURLEncoding.Strict().DecodeString(string(admission.CommandID))
	if err != nil || len(a.marker) != 16 {
		t.Fatal("phone input proof lost its exact native anonymization admission", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var mappings int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.request_key_mappings
 WHERE tenant_id=$1 AND command_id=$2`, string(scope.TenantID), command).Scan(&mappings); err != nil || mappings != 1 {
		t.Fatal("phone input proof requires one exact original keyed request mapping", err)
	}

	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_phone_reset_request_input_custody AS `+a.snapshotSQL, a.args...); err != nil {
		t.Fatal("save database-side genuine phone request input custody comparison", err)
	}
	a.assertRetained(pool.Raw())
	a.assertSafeReceipt()
	replayed, err := fresh().RequestPasswordReset(ctx, request)
	if err != nil || replayed != original {
		t.Fatal("genuine original keyed request did not retain its pre-disposal receipt", err)
	}
	a.assertRetained(pool.Raw())
	return a
}

func (a *nativePhoneResetRequestInputAcceptance) assertPendingAdmission(tx pgx.Tx, held bool) {
	a.t.Helper()
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(a.ctx, tx, a.scope, kernel.UserAnonymizeConsumerSelection{
		ID: "identity/password", Contract: a.pin.Contract, RetentionPolicyVersion: a.pin.RetentionPolicyVersion,
	})
	marker, decodeErr := base64.RawURLEncoding.Strict().DecodeString(string(admission.CommandID))
	if err != nil || decodeErr != nil || admission.Held != held || !bytes.Equal(marker, a.marker) {
		a.t.Fatal("phone input phase lost the same live pending admission or current legal hold", err, decodeErr)
	}
}

func (a *nativePhoneResetRequestInputAcceptance) assertRetained(q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) {
	a.t.Helper()
	var unchanged, sameInput, present bool
	if err := q.QueryRow(a.ctx, `WITH current AS (`+a.snapshotSQL+`)
 SELECT current.retained=original.retained,current.input=original.input,
 current.present AND current.marker IS NULL
 FROM current CROSS JOIN public.identity_test_phone_reset_request_input_custody original`, a.args...).Scan(&unchanged, &sameInput, &present); err != nil || !unchanged || !sameInput || !present {
		a.t.Fatal("held or rolled-back phone input phase changed original input, generated output, receipt or another owner", err)
	}
}

func (a *nativePhoneResetRequestInputAcceptance) assertErased(q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) {
	a.t.Helper()
	var unchanged, absent bool
	var marker []byte
	if err := q.QueryRow(a.ctx, `WITH current AS (`+a.snapshotSQL+`)
 SELECT current.retained=original.retained,NOT current.present,current.marker
 FROM current CROSS JOIN public.identity_test_phone_reset_request_input_custody original`, a.args...).Scan(&unchanged, &absent, &marker); err != nil || !unchanged || !absent || !bytes.Equal(marker, a.marker) {
		a.t.Fatal("phone input disposal failed exact input-only erasure or changed retained output, plan, claim or other custody", err)
	}
}

func (a *nativePhoneResetRequestInputAcceptance) assertSafeReceipt() {
	a.t.Helper()
	a.assertLive()
	a.assertDenied()
	recovered, err := a.recover()
	if err != nil || recovered != a.original || *a.screeningCalls != 0 {
		a.t.Fatal("proof-free exact recovery lost its original safe phone request receipt or executed screening", err)
	}
}

const nativePhoneResetRequestInputCustodySQL = `SELECT sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j),
 'other_commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.purpose,c.command_id) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id<>$2),
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2),
 'input_identity',to_jsonb(k)-ARRAY['request_preparation_ciphertext','request_preparation_erased_by'],
 'other_inputs',(SELECT jsonb_agg(to_jsonb(m) ORDER BY to_jsonb(m)::text) FROM identity.request_key_mappings m WHERE m.tenant_id=$1 AND m.command_id<>$2),
 'challenge',(SELECT to_jsonb(o) FROM phone_codes.challenges o WHERE o.tenant_id=$1 AND o.issue_command_id=$2),
 'totp',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.factor_id) FROM identity_mfa.totp_factors f WHERE f.tenant_id=$1 AND f.user_id=$3),
 'factor_authority',(SELECT to_jsonb(a) FROM identity_mfa.factor_authorities a WHERE a.tenant_id=$1 AND a.user_id=$3),
 'grants',(SELECT jsonb_agg(to_jsonb(g) ORDER BY to_jsonb(g)::text) FROM public.capability_identity_one_use g WHERE g.tenant_id=$1),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.effect_index) FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=$2),
 'phone',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.identifier_id) FROM identity.identifiers p WHERE p.tenant_id=$1 AND p.user_id=$3 AND p.kind='phone'),
 'material',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1 AND p.user_id=$3),
 'references',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.credential_id) FROM identity.credential_references c WHERE c.tenant_id=$1 AND c.user_id=$3),
 'browser',(SELECT to_jsonb(p) FROM @browser@ p WHERE p.tenant_id=$1 AND p.flow_id=$4),
 'risk',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.record_id) FROM @risk@ r WHERE r.tenant_id=$1 AND r.user_id=$3),
 'risk_windows',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.operation,r.phase,r.dimension,r.root_key) FROM @risk_windows@ r WHERE r.namespace='phone-recovery' AND r.tenant_id=$1),
 'risk_attempts',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.attempt_digest) FROM @risk_attempts@ r WHERE r.namespace='phone-recovery' AND r.tenant_id=$1),
 'audit',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.identity_command_bindings a WHERE a.command_id=$2),
 'audit_records',(SELECT jsonb_agg(to_jsonb(a) ORDER BY to_jsonb(a)::text) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id WHERE b.command_id=$2),
 'events',(SELECT jsonb_agg(to_jsonb(e) ORDER BY to_jsonb(e)::text) FROM public.identity_outbox_bindings e WHERE e.command_id=$2),
 'user',(SELECT to_jsonb(u)-ARRAY['legal_hold','legal_hold_version'] FROM identity.users u WHERE u.tenant_id=$1 AND u.user_id=$3),
 'cascades',(SELECT jsonb_agg(to_jsonb(a) ORDER BY a.cascade_id,a.generation) FROM identity.user_anonymize_cascades a WHERE a.tenant_id=$1 AND a.user_id=$3),
 'consumers',(SELECT jsonb_agg(to_jsonb(m) ORDER BY m.cascade_id,m.generation,m.ordinal) FROM identity.user_anonymize_consumers m JOIN identity.user_anonymize_cascades a USING(tenant_id,cascade_id,generation) WHERE a.tenant_id=$1 AND a.user_id=$3)
 )::text,'UTF8')) AS retained,
 sha256(k.request_preparation_ciphertext) AS input,
 k.request_preparation_ciphertext IS NOT NULL AS present,k.request_preparation_erased_by AS marker
 FROM identity.commands j JOIN identity.request_key_mappings k
 ON (k.tenant_id,k.command_id,k.route_id)=(j.tenant_id,j.command_id,j.purpose)
 WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-request' AND j.command_id=$2`
