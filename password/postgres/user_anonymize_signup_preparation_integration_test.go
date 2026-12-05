//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"strconv"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	password "github.com/faustbrian/go-identity/password"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestUserAnonymizeSignupOutputErasureNative(t *testing.T) {
	testNativeSigninPhaseIntegration(t, "user anonymize signup output", testUserAnonymizeSignupOutputErasure)
}

func testUserAnonymizeSignupOutputErasure(t *testing.T, ctx context.Context, pool *database.Pool, service *SignupService, _ SignupConfig, _ *keyring.Provider, fresh func(string, byte) password.SignupRequest) {
	t.Helper()
	request := fresh("erase-signup-output@example.test", 'E')
	original, err := service.Signup(ctx, request)
	if err != nil || original.Validate() != nil || original.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine native signup did not commit its original output", err)
	}
	neutralRequest := fresh(string(request.Email), 'F')
	neutral, err := service.Signup(ctx, neutralRequest)
	if err != nil || neutral.Validate() != nil || neutral.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine occupied-address signup did not commit neutral history", err)
	}
	unrelatedRequest := fresh("retained-signup-output@example.test", 'G')
	unrelated, err := service.Signup(ctx, unrelatedRequest)
	if err != nil || unrelated.Validate() != nil || unrelated.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("genuine unrelated signup did not commit its own output", err)
	}
	command := base64Command(t, original.Recovery)
	var subject string
	var profile int16
	var committedSignup, originalOutputPresent, provenanceMatches bool
	readErr := pool.Raw().QueryRow(ctx, `SELECT b.user_id,
 j.state='committed',COALESCE(j.preparation_profile,0),
 j.preparation_ciphertext IS NOT NULL AND COALESCE(octet_length(j.preparation_ciphertext)>0,false),
 COALESCE(j.preparation_ciphertext_generation=j.preparation_started_generation,false)
 FROM identity.commands j JOIN identity.registration_bindings b USING(tenant_id,purpose,command_id)
 WHERE j.tenant_id=$1 AND j.command_id=$2`, string(request.TenantID), command).Scan(&subject, &committedSignup, &profile, &originalOutputPresent, &provenanceMatches)
	supportedProfile := profile >= 1 && profile <= 4
	if readErr != nil || !committedSignup || !supportedProfile || !originalOutputPresent || !provenanceMatches {
		t.Fatalf("the selected genuine signup lacks generated output custody: read_failed=%t committed=%t profile=%d supported_profile=%t output_present=%t provenance_matches=%t", readErr != nil, committedSignup, profile, supportedProfile, originalOutputPresent, provenanceMatches)
	}

	// Only the pending anonymization admission and its initial lawful hold are
	// synthetic. Signups, generated ciphertext, effects and recovery use their
	// public native owners, not copied journal or registration rows.
	scope, materialSelection := userAnonymizeMaterialPendingFixture(t, ctx, pool, password.CredentialKey{TenantID: request.TenantID, SubjectID: identity.UserID(subject)}, command)
	selection := kernel.UserAnonymizeSignupOutputSelection{Contract: materialSelection.Contract, RetentionPolicyVersion: materialSelection.RetentionPolicyVersion}
	history, err := (kernel.UserAnonymizeSignupOutputMigrationSource{Version: 504, ValidationVersion: 505}).Load(ctx)
	if err != nil {
		t.Fatal("load the optional generated-signup-output erasure suffix", err)
	}
	for _, migration := range history {
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("install the optional generated-signup-output erasure suffix", err)
		}
	}

	read := func(result password.SignupResult) userAnonymizeSignupOutputSnapshot {
		t.Helper()
		return readUserAnonymizeSignupOutputSnapshot(t, ctx, pool, request.TenantID, base64Command(t, result.Recovery))
	}
	before, neutralBefore, unrelatedBefore := read(original), read(neutral), read(unrelated)
	if !before.generated || !before.requestInput || !before.verifier || before.markerPresent || before.deliveries != 1 || before.grants != 1 ||
		neutralBefore.deliveries != 0 || neutralBefore.grants != 0 || !unrelatedBefore.generated {
		t.Fatal("genuine positive, neutral and unrelated signup partitions were not established")
	}
	stage := func(selected kernel.UserAnonymizeCascadeScope, pin kernel.UserAnonymizeSignupOutputSelection, commit bool) (kernel.UserAnonymizeSignupOutputResult, error) {
		t.Helper()
		tx, err := pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal("begin caller-owned output erasure work", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		result, err := kernel.StageUserAnonymizeSignupOutputErasure(ctx, tx, selected, pin)
		if err != nil || !commit {
			return result, err
		}
		if err := tx.Commit(ctx); err != nil {
			return kernel.UserAnonymizeSignupOutputResult{}, err
		}
		return result, nil
	}
	for range 2 {
		got, err := stage(scope, selection, true)
		if err != nil || got.Status != kernel.UserAnonymizeSignupOutputHeld || read(original) != before {
			t.Fatal("a held retry changed retained generated output or signup history", err)
		}
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1
 WHERE tenant_id=$1 AND user_id=$2`, string(scope.TenantID), string(scope.UserID)); err != nil {
		t.Fatal("release the synthetic admission fixture's lawful hold", err)
	}
	for _, variant := range []struct {
		name string
		edit func(*kernel.UserAnonymizeCascadeScope, *kernel.UserAnonymizeSignupOutputSelection)
	}{
		{"generation", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeSignupOutputSelection) {
			s.Generation++
		}},
		{"cascade", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeSignupOutputSelection) {
			s.CascadeID, _ = identity.NewCascadeID()
		}},
		{"tenant", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeSignupOutputSelection) {
			s.TenantID = "other-signup-output-tenant"
		}},
		{"subject", func(s *kernel.UserAnonymizeCascadeScope, _ *kernel.UserAnonymizeSignupOutputSelection) {
			s.UserID = signinTestUser
		}},
		{"contract", func(_ *kernel.UserAnonymizeCascadeScope, p *kernel.UserAnonymizeSignupOutputSelection) {
			p.Contract.Version++
		}},
		{"fingerprint", func(_ *kernel.UserAnonymizeCascadeScope, p *kernel.UserAnonymizeSignupOutputSelection) {
			p.Contract.Fingerprint[0]++
		}},
		{"retention", func(_ *kernel.UserAnonymizeCascadeScope, p *kernel.UserAnonymizeSignupOutputSelection) {
			p.RetentionPolicyVersion++
		}},
	} {
		t.Run(variant.name, func(t *testing.T) {
			selected, pin := scope, selection
			variant.edit(&selected, &pin)
			if _, err := stage(selected, pin, true); err == nil {
				t.Fatal("nonmatching admitted custody reported successful erasure")
			}
			if read(original) != before {
				t.Fatal("rejected custody changed the original signup")
			}
		})
	}
	staged, err := stage(scope, selection, false)
	if err != nil || staged.Status != kernel.UserAnonymizeSignupOutputStaged || read(original) != before {
		t.Fatal("caller rollback did not preserve the exact original generated bytes and history", err)
	}
	committed, err := stage(scope, selection, true)
	if err != nil || committed.Status != kernel.UserAnonymizeSignupOutputStaged {
		t.Fatal("fresh admitted work did not commit generated output erasure", err)
	}
	after := read(original)
	var markerMatches bool
	if err := pool.Raw().QueryRow(ctx, `SELECT preparation_ciphertext IS NULL AND preparation_ciphertext_generation IS NULL
 AND signup_output_erased_cascade_id=$3 AND signup_output_erased_generation=$4::numeric
 FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, string(scope.TenantID), command, string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10)).Scan(&markerMatches); err != nil || !markerMatches {
		t.Fatal("committed output erasure lacks its exact durable cascade generation", err)
	}
	want := before
	want.generated, want.outputDigest, want.markerPresent = false, after.outputDigest, true
	if after != want {
		t.Fatal("output erasure changed more than generated ciphertext, generation and erasure custody")
	}
	for range 2 {
		got, err := stage(scope, selection, true)
		if err != nil || got != committed || read(original) != after {
			t.Fatal("an exact committed retry changed its outcome or original terminal history", err)
		}
	}
	for _, original := range []struct {
		request password.SignupRequest
		result  password.SignupResult
	}{{request, original}, {neutralRequest, neutral}, {unrelatedRequest, unrelated}} {
		got, err := service.Signup(ctx, original.request)
		if err != nil || got.Validate() != nil || got.Outcome != identity.CommitOutcomeCommitted || !got.Replayed || got.Recovery != original.result.Recovery || got.VerificationRequired != original.result.VerificationRequired {
			t.Fatal("ordinary keyed signup retry lost its original committed outcome", err)
		}
		recovery := password.SignupRecoveryRequest{Recovery: original.result.Recovery, Cookie: original.request.Cookie, Caller: original.request.Caller, Origin: original.request.Origin, Network: original.request.Network, Device: original.request.Device}
		got, err = service.RecoverSignup(ctx, recovery)
		if err != nil || got.Validate() != nil || got.Outcome != identity.CommitOutcomeCommitted || !got.Replayed || got.Recovery != original.result.Recovery || got.VerificationRequired != original.result.VerificationRequired {
			t.Fatal("ordinary password-free signup recovery lost its original committed outcome", err)
		}
	}
	wrongCookie := auth.NewBearerCredential(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))
	if _, err := service.RecoverSignup(ctx, password.SignupRecoveryRequest{Recovery: original.Recovery, Cookie: wrongCookie, Caller: request.Caller, Origin: request.Origin, Network: request.Network, Device: request.Device}); err == nil {
		t.Fatal("erased output weakened original recovery cookie custody")
	}
	if read(original) != after || read(neutral) != neutralBefore || read(unrelated) != unrelatedBefore {
		t.Fatal("retry or recovery restored erased output, added effects, or changed neutral or unrelated signup custody")
	}
}

type userAnonymizeSignupOutputSnapshot struct {
	commandDigest, outputDigest, inputDigest, registrationDigest, credentialDigest string
	generated, requestInput, verifier, markerPresent                               bool
	deliveries, grants, audits, events                                             int
}

func readUserAnonymizeSignupOutputSnapshot(t *testing.T, ctx context.Context, pool *database.Pool, tenant identity.TenantID, command []byte) userAnonymizeSignupOutputSnapshot {
	t.Helper()
	var out userAnonymizeSignupOutputSnapshot
	// Compare opaque custody only by digests. The command digest excludes only
	// the explicitly erasable pair and its durable marker; all other structural
	// source, declaration, terminal result and journal fields must stay exact.
	if err := pool.Raw().QueryRow(ctx, `SELECT
 md5((to_jsonb(j)-ARRAY['preparation_ciphertext','preparation_ciphertext_generation','signup_output_erased_cascade_id','signup_output_erased_generation'])::text),
 md5(jsonb_build_array(j.preparation_ciphertext,j.preparation_ciphertext_generation)::text),
 j.preparation_ciphertext IS NOT NULL AND j.preparation_ciphertext_generation IS NOT NULL,
 j.signup_output_erased_cascade_id IS NOT NULL OR j.signup_output_erased_generation IS NOT NULL,
 COALESCE((SELECT md5(to_jsonb(r)::text) FROM identity.request_key_mappings r WHERE r.tenant_id=$1 AND r.command_id=$2),''),
 EXISTS(SELECT 1 FROM identity.request_key_mappings r WHERE r.tenant_id=$1 AND r.command_id=$2 AND r.request_preparation_ciphertext IS NOT NULL),
 COALESCE((SELECT md5(to_jsonb(b)::text) FROM identity.registration_bindings b WHERE b.tenant_id=$1 AND b.command_id=$2),''),
 COALESCE((SELECT md5(to_jsonb(p)::text) FROM identity_password.credentials p JOIN identity.registration_bindings b USING(tenant_id,user_id,credential_id) WHERE b.tenant_id=$1 AND b.command_id=$2),''),
 EXISTS(SELECT 1 FROM identity_password.credentials p JOIN identity.registration_bindings b USING(tenant_id,user_id,credential_id) WHERE b.tenant_id=$1 AND b.command_id=$2 AND p.encoded_hash IS NOT NULL),
 (SELECT count(*) FROM identity.delivery_intents d WHERE d.command_id=$2),
 (SELECT count(*) FROM capability_identity_one_use c WHERE c.origin_command_id=$3),
 (SELECT count(*) FROM audit.identity_command_bindings a WHERE a.command_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings e WHERE e.command_id=$2)
 FROM identity.commands j WHERE j.tenant_id=$1 AND j.command_id=$2`, string(tenant), command, base64.RawURLEncoding.EncodeToString(command)).Scan(
		&out.commandDigest, &out.outputDigest, &out.generated, &out.markerPresent,
		&out.inputDigest, &out.requestInput, &out.registrationDigest, &out.credentialDigest, &out.verifier,
		&out.deliveries, &out.grants, &out.audits, &out.events); err != nil {
		t.Fatal("read the exact signup's redacted persistence and effect snapshot", err)
	}
	return out
}
