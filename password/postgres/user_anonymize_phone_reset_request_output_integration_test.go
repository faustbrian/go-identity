//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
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

// Run only after the actual keyed request, original browser, SMS/code and
// canonical capability have reached their real native readers. The enclosing
// fixture owns only the pending lifecycle admission, not issuance or recovery.
func testNativePhoneResetRequestOutputErasure(t *testing.T, ctx context.Context, pool *database.Pool, fresh func() *PhonePasswordResetRequestService, screening password.HashPreparationConfig, crypto *envelope.Service, scope kernel.UserAnonymizeCascadeScope, pin UserAnonymizeMaterialSelection, request phone.PasswordResetRequestRequest, original phone.PasswordResetRequestResult, assertDenied, assertLive func()) {
	t.Helper()
	input, err := request.Bindings()
	if err != nil || original.Outcome != identity.CommitOutcomeCommitted || original.CommandID == "" {
		t.Fatal("phone output disposal requires the genuine original committed keyed request", err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(original.CommandID))
	if err != nil || len(command) != 16 || input.TenantID != scope.TenantID {
		t.Fatal("original request lost its exact native command scope", err)
	}
	native := fresh().read()
	_, flowID, _, err := input.Flow.Bindings()
	if err != nil {
		t.Fatal("original request lost its genuine browser", err)
	}

	// Consume the exact producer histories, not copied index SQL. These sources
	// have separate Capability ledgers; this disposable consumer fixture installs
	// their bytes directly, as the existing native email-reset fixture does.
	for _, source := range []struct {
		files fs.FS
		name  string
	}{
		{issuerpg.PasswordResetDeliveryIndexMigrations(), "001_password_reset_delivery_origins.sql"},
		{issuerpg.PhoneResetDeliveryIndexMigrations(), "001_phone_password_reset_origins.sql"},
	} {
		wire, err := fs.ReadFile(source.files, source.name)
		if err != nil {
			t.Fatal("load the exact producer-owned reset origin prerequisite", err)
		}
		if _, err := pool.Raw().Exec(ctx, string(wire)); err != nil {
			t.Fatal("install the exact producer-owned reset origin prerequisite", err)
		}
	}
	for _, source := range []migrations.Source{
		kernel.UserAnonymizeSignupOutputMigrationSource{Version: 520, ValidationVersion: 521},
		kernel.UserAnonymizePasswordChangeOutputMigrationSource{Version: 522, ValidationVersion: 523},
		kernel.UserAnonymizePasswordResetCompletionOutputMigrationSource{Version: 524, ValidationVersion: 525},
		kernel.UserAnonymizePhoneResetCompletionOutputMigrationSource{Version: 526, ValidationVersion: 527},
		kernel.UserAnonymizePasswordResetRequestOutputMigrationSource{Version: 528, ValidationVersion: 529},
		kernel.UserAnonymizePhoneResetRequestOutputMigrationSource{Version: 530, ValidationVersion: 531},
		kernel.UserAnonymizePhoneResetRequestOutputProgressMigrationSource{Version: 532, ValidationVersion: 533},
	} {
		history, err := source.Load(ctx)
		if err != nil {
			t.Fatal("load selected native output histories", err)
		}
		for _, step := range history {
			func() {
				tx, err := pool.Raw().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				if _, err := tx.Exec(ctx, step.UpSQL()); err != nil {
					t.Fatal("install additive output phase without changing earlier history", step.Name(), err)
				}
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			}()
		}
	}

	// Recover is exposed by the genuine public request/completion composite.
	// Reuse existing native password primitive/dummy custody and a real TOTP
	// verifier; recovery must never enter its separately configured screening.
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
	screening.Policy = policy
	screeningCalls := 0
	screening.Collect = func(context.Context, risk.Context, primitive.Secret) ([]risk.Signal, error) {
		screeningCalls++
		return nil, password.ErrPasswordWork
	}
	completion := func() *PhonePasswordResetService {
		t.Helper()
		service, err := NewPhonePasswordResetService(fresh(), PhonePasswordResetCompletionConfig{
			ConfigurationID: "phone-reset-request-output-recovery-v1", AttemptKeyVersion: 1, TOTP: verifier, Screening: screening,
		})
		if err != nil {
			t.Fatal("construct genuine public phone recovery composition", err)
		}
		return service
	}
	query := identity.RecoveryQuery{CommandID: original.CommandID, TenantID: scope.TenantID, UserID: scope.UserID,
		RecordID: string(original.CommandID), ActorID: identity.ActorID(input.Caller.Request.Subject.ID),
		ActorKind: input.Caller.Request.Subject.Kind, OperationID: phoneResetRequestOperation().OperationID}
	caller := input.Caller.Clone()
	caller.Request.Resource.ID = authorization.ResourceID(scope.UserID)
	assertReceipt := func() {
		t.Helper()
		// Only query and current authorization enter explicit recovery: no
		// reset proof, SMS/TOTP, browser bearer or password is supplied.
		recovered, err := completion().RecoverPasswordResetRequest(ctx, query, caller)
		if err != nil || recovered != original || screeningCalls != 0 {
			t.Fatal("proof-free recovery changed the original safe keyed request receipt or performed screening", err)
		}
		replayed, err := fresh().RequestPasswordReset(ctx, request)
		if err != nil || replayed != original || screeningCalls != 0 {
			t.Fatal("original initiating keyed replay reconstructed disposed output or changed its safe receipt", err)
		}
	}

	tables := strings.NewReplacer(
		"@browser@", pgx.Identifier{native.primary.c.Session.Schema, "preauth_transactions"}.Sanitize(),
		"@risk@", pgx.Identifier{native.c.Risk.Store.Schema, "issued_evidence"}.Sanitize(),
		"@risk_windows@", pgx.Identifier{native.c.Risk.Store.Schema, "durable_counter_windows"}.Sanitize(),
		"@risk_attempts@", pgx.Identifier{native.c.Risk.Store.Schema, "durable_counter_attempts"}.Sanitize(),
	)
	snapshotSQL := tables.Replace(nativePhoneResetRequestOutputCustodySQL)
	args := []any{string(scope.TenantID), command, string(scope.UserID), string(original.CommandID), flowID}
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_phone_reset_request_output_custody AS `+snapshotSQL, args...); err != nil {
		t.Fatal("save bounded database-side genuine phone request custody comparison", err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if _, err := pool.Raw().Exec(cleanup, `DROP TABLE public.identity_test_phone_reset_request_output_custody`); err != nil {
			t.Error("remove disposable phone request custody comparison", err)
		}
	}()
	assertCustody := func(q interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}, originalOutput bool) {
		t.Helper()
		var retained, sameOutput bool
		if err := q.QueryRow(ctx, `WITH current AS (`+snapshotSQL+`)
 SELECT current.retained=original.retained,current.output=original.output
 FROM current CROSS JOIN public.identity_test_phone_reset_request_output_custody original`, args...).Scan(&retained, &sameOutput); err != nil || !retained || sameOutput != originalOutput {
			t.Fatal("phone request output work changed original receipt, input, grant, SMS, factor, delivery or retained history", err)
		}
	}
	selection := kernel.UserAnonymizePhoneResetRequestOutputSelection{Contract: pin.Contract, RetentionPolicyVersion: pin.RetentionPolicyVersion}
	stage := func(commit bool, want kernel.UserAnonymizePhoneResetRequestOutputStatus) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		out, err := kernel.StageUserAnonymizePhoneResetRequestOutputErasure(ctx, tx, scope, original.CommandID, selection)
		if err != nil || out.Status != want {
			t.Fatal("actual original phone request did not retain the exact admitted output disposition", err)
		}
		assertCustody(tx, want == kernel.UserAnonymizePhoneResetRequestOutputHeld)
		if commit {
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	assertLive()
	assertDenied()
	assertReceipt()
	stage(true, kernel.UserAnonymizePhoneResetRequestOutputHeld)
	assertCustody(pool.Raw(), true)
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the exact pending fixture's current hold", err)
	}
	testNativePhoneResetRequestOutputProgress(t, ctx, pool, native.primary.c.Repository, scope, pin, original.CommandID)
	testNativePhoneResetRequestOrigins(t, ctx, pool, native.primary.c.Repository, scope, pin, original.CommandID, true)
	stage(false, kernel.UserAnonymizePhoneResetRequestOutputStaged)
	assertCustody(pool.Raw(), true)
	for range 2 {
		stage(true, kernel.UserAnonymizePhoneResetRequestOutputStaged)
		var erased bool
		if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND phone_reset_request_output_erased_cascade_id=$3 AND phone_reset_request_output_erased_generation=$4::bigint
 FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.phone.password-reset-request' AND command_id=$2`,
			string(scope.TenantID), command, string(scope.CascadeID), scope.Generation).Scan(&erased); err != nil || !erased {
			t.Fatal("original generated output did not retain its exact pending cascade marker", err)
		}
		testNativePhoneResetRequestOrigins(t, ctx, pool, native.primary.c.Repository, scope, pin, original.CommandID, false)
		testNativePhoneResetRequestInputOrigins(t, ctx, pool, native.primary.c.Repository, scope, pin, original.CommandID, false)
		assertLive()
		assertDenied()
		assertReceipt()
		assertCustody(pool.Raw(), false)
	}
}

const nativePhoneResetRequestOutputCustodySQL = `SELECT sha256(convert_to(jsonb_build_object(
 'command',to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','phone_reset_request_output_erased_cascade_id','phone_reset_request_output_erased_generation'],
 'other_commands',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.purpose,c.command_id) FROM identity.commands c WHERE c.tenant_id=$1 AND c.command_id<>$2),
 'claim',(SELECT to_jsonb(c) FROM identity.identity_command_id_claims c WHERE c.tenant_id=$1 AND c.command_id=$2),
 'input',(SELECT to_jsonb(k) FROM identity.request_key_mappings k WHERE k.tenant_id=$1 AND k.command_id=$2),
 'challenge',(SELECT to_jsonb(o) FROM phone_codes.challenges o WHERE o.tenant_id=$1 AND o.issue_command_id=$2),
 'totp',(SELECT jsonb_agg(to_jsonb(f) ORDER BY f.factor_id) FROM identity_mfa.totp_factors f WHERE f.tenant_id=$1 AND f.user_id=$3),
 'factor_authority',(SELECT to_jsonb(a) FROM identity_mfa.factor_authorities a WHERE a.tenant_id=$1 AND a.user_id=$3),
 'grant',(SELECT to_jsonb(g) FROM public.capability_identity_one_use g WHERE g.tenant_id=$1 AND g.subject_id=$3 AND g.origin_command_id=$4 AND g.purpose='identity.phone.password-reset-complete'),
 'delivery',(SELECT jsonb_agg(to_jsonb(d) ORDER BY d.effect_index) FROM identity.delivery_intents d WHERE d.tenant_id=$1 AND d.command_id=$2),
 'phone',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.identifier_id) FROM identity.identifiers p WHERE p.tenant_id=$1 AND p.user_id=$3 AND p.kind='phone'),
 'material',(SELECT jsonb_agg(to_jsonb(p) ORDER BY p.credential_id) FROM identity_password.credentials p WHERE p.tenant_id=$1 AND p.user_id=$3),
 'references',(SELECT jsonb_agg(to_jsonb(c) ORDER BY c.credential_id) FROM identity.credential_references c WHERE c.tenant_id=$1 AND c.user_id=$3),
 'browser',(SELECT to_jsonb(p) FROM @browser@ p WHERE p.tenant_id=$1 AND p.flow_id=$5),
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
 sha256(convert_to(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text,'UTF8')) AS output
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.purpose='identity.phone.password-reset-request' AND j.command_id=$2`
