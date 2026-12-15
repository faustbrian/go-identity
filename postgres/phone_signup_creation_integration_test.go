//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgconn"
)

// These isolated SQL seams exercise production creation/projection/recovery and
// populated migration storage. Work's checked OTP state and original command
// journal are fixtures, not genuine OTP comparison, pre-auth, factor, session,
// audit or outbox completion. The native public journey must prove those owners.
func phoneSignupCreationStore(t *testing.T, installPhone bool) (context.Context, *database.Pool, *Repository, PhoneSignupCreationMigrationSource) {
	t.Helper()
	ctx, pool, _ := newAccountAuthorityStore(t)
	base := AccountMigrationSource{Base: CredentialMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}, Version: 12}
	registration := PasskeyRegistrationMigrationSource{Base: PasswordSignupAcceptanceMigrationSource{
		Base: PasswordRegistrationMigrationSource{Base: IdentifierNormalizationMigrationSource{
			Base: IdentifierMutationMigrationSource{Base: base, Version: 13}, Version: 14}, Version: 15}, Version: 16}, Version: 17}
	source := PhoneSignupCreationMigrationSource{Base: registration, Version: 18}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if migration.Version() <= 12 || !installPhone && migration.Version() == 18 {
			continue
		}
		if _, err := pool.Raw().Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal("registration history", migration.Version(), err)
		}
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: 2 * time.Second, AttributeSchemas: []identity.AttributeSchema{storageSchema()}})
	if err != nil {
		t.Fatal(err)
	}
	return ctx, pool, repository, source
}

func seedPhoneSignupCreationCommand(t *testing.T, ctx context.Context, pool *database.Pool, binding identity.CommandBinding) {
	t.Helper()
	id, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields) VALUES($1,$2,$3,$4,1,$5)`, id, string(binding.TenantID), binding.OperationID, make([]byte, 32), []byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.commands(command_id,tenant_id,purpose) VALUES($1,$2,$3)`, id, string(binding.TenantID), binding.OperationID); err != nil {
		t.Fatal(err)
	}
}

func TestPhoneSignupCreationPopulatedMigration(t *testing.T) {
	ctx, pool, _, source := phoneSignupCreationStore(t, false)
	type disposition struct {
		purpose                      string
		user, identifier, credential any
		accepted                     bool
	}
	retained := []disposition{
		{"identity.password.signup", "password-user", "password-email", "password", false},
		{"identity.password.signup", nil, nil, nil, true},
		{"identity.username.signup", "username-user", "username-email", "username-password", false},
		{"identity.username.signup", nil, nil, nil, true},
		{"identity.magic-link.consume", "magic-user", "magic-email", nil, false},
		{"identity.passkey.register-verify", "passkey-user", nil, "passkey", false},
	}
	insert := func(row disposition) error {
		binding := codecBinding()
		binding.CommandID, _ = identity.NewCommandID()
		binding.OperationID = row.purpose
		seedPhoneSignupCreationCommand(t, ctx, pool, binding)
		id, _ := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
		_, err := pool.Raw().Exec(ctx, `INSERT INTO identity.registration_bindings(tenant_id,purpose,command_id,user_id,identifier_id,credential_id,accepted_only) VALUES($1,$2,$3,$4,$5,$6,$7)`, string(binding.TenantID), row.purpose, id, row.user, row.identifier, row.credential, row.accepted)
		return err
	}
	for _, row := range retained {
		if err := insert(row); err != nil {
			t.Fatal("existing disposition", row.purpose, err)
		}
	}
	phone := disposition{"identity.phone.verify", "phone-user", "phone-id", nil, false}
	var constraint *pgconn.PgError
	if err := insert(phone); !errors.As(err, &constraint) || constraint.Code != "23514" {
		t.Fatal("predecessor did not reject phone registration", err)
	}
	history, err := source.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, history[len(history)-1].UpSQL()); err != nil {
		t.Fatal("populated phone registration upgrade", err)
	}
	if err := insert(phone); err != nil {
		t.Fatal("phone registration evidence rejected", err)
	}
	for _, row := range []disposition{
		{"identity.phone.verify", nil, nil, nil, true},
		{"identity.phone.verify", "phone-with-password", "phone-with-password", "password", false},
		{"identity.phone.verify", "phone-without-identifier", nil, nil, false},
		{"identity.magic-link.consume", "magic-with-password", "magic-with-password", "password", false},
		{"identity.passkey.register-verify", "passkey-with-phone", "phone", "passkey", false},
		{"identity.password.signup", "password-without-reference", "email", nil, false},
	} {
		constraint = nil
		if err := insert(row); !errors.As(err, &constraint) || constraint.Code != "23514" {
			t.Fatal("cross-profile disposition admitted", row.purpose, err)
		}
	}
	var rows int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.registration_bindings`).Scan(&rows); err != nil || rows != len(retained)+1 {
		t.Fatal("migration changed populated registration rows", rows, err)
	}
	for _, row := range retained {
		var matches int
		if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.registration_bindings WHERE purpose=$1 AND user_id IS NOT DISTINCT FROM $2 AND identifier_id IS NOT DISTINCT FROM $3 AND credential_id IS NOT DISTINCT FROM $4 AND accepted_only=$5`, row.purpose, row.user, row.identifier, row.credential, row.accepted).Scan(&matches); err != nil || matches != 1 {
			t.Fatal("prior disposition changed", row.purpose, err)
		}
	}
}

func TestPhoneSignupCreationPostgres(t *testing.T) {
	ctx, pool, repository, _ := phoneSignupCreationStore(t, true)
	for _, mode := range []string{"commit", "rollback", "unchecked", "different-original-send", "existing-account", "existing-phone", "existing-same-phone", "retired-phone", "foreign-tenant-phone"} {
		t.Run(mode, func(t *testing.T) {
			owner, spec, raw := phoneSignupCreationFixture(t)
			spec.Binding.CommandID, _ = identity.NewCommandID()
			spec.Binding.RecordID, spec.Binding.TenantID = string(spec.Binding.CommandID), identity.TenantID("creation-"+mode)
			owner.intent.Creation.Binding = spec.Binding
			owner.intent.Creation.Binding.OperationID, owner.intent.Creation.Binding.SchemaID, owner.intent.Creation.Binding.SchemaVersion = "identity.user.create", "fields", 1
			owner.intent.Creation.Binding.UserID, owner.intent.Creation.Binding.AnonymousFlowID = owner.intent.Identifier.UserID, ""
			owner.intent.Creation.Binding.RecordID = ""
			var err error
			owner.domain, err = NewPhoneEnrollmentDomain(repository, PhoneEnrollmentDomainConfig{
				NormalizationProfile: owner.intent.Identifier.NormalizationProfile, NormalizationVersion: 1,
				CurrentIdentifierKeyVersion: 1, RetainedIdentifierKeys: map[uint32][32]byte{1: {7}}, ReuseCooldown: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			spec.Fields, err = PhoneSignupCreationFields(owner.intent)
			if err != nil {
				t.Fatal(err)
			}
			command := phoneSignupCreationCommandFixture(t, spec)
			seedPhoneSignupCreationCommand(t, ctx, pool, spec.Binding)
			if mode == "existing-account" || mode == "existing-same-phone" {
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',7)`, string(spec.Binding.TenantID), string(owner.intent.Identifier.UserID)); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "existing-phone" || mode == "existing-same-phone" || mode == "foreign-tenant-phone" {
				tenant, user := string(spec.Binding.TenantID), "other-user"
				if mode == "existing-same-phone" {
					user = string(owner.intent.Identifier.UserID)
				}
				if mode == "foreign-tenant-phone" {
					tenant += "-other"
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,$2,'active',1) ON CONFLICT DO NOTHING`, tenant, user); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifiers(tenant_id,user_id,identifier_id,kind,canonical_value,version,verification_state,verification_version) VALUES($1,$2,$3,'phone',$4,1,1,1)`, tenant, user, string(owner.intent.Identifier.ID), owner.intent.Identifier.CanonicalValue); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "retired-phone" {
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES($1,'retired-user','active',1)`, string(spec.Binding.TenantID)); err != nil {
					t.Fatal(err)
				}
				digest := identifierReuseDigest([32]byte{7}, spec.Binding.TenantID, identity.IdentifierPhone, owner.intent.Identifier.CanonicalValue)
				if _, err := pool.Raw().Exec(ctx, `INSERT INTO identity.identifier_retirements(tenant_id,user_id,identifier_id,kind,record_version,verification_version,removed,command_id,key_version,value_digest,retired_at,reuse_until) VALUES($1,'retired-user','retired-phone','phone',1,1,true,$2,1,$3,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour')`, string(spec.Binding.TenantID), string(spec.Binding.CommandID), digest[:]); err != nil {
					t.Fatal(err)
				}
			}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			plan := &admittedKernelPlan{binding: spec.Binding, feature: raw.Feature, fingerprint: [32]byte{7}, otp: cloneOTPPlan(raw.OTP),
				lifecycle: raw.Lifecycle, audits: raw.Audits, subjectType: raw.SubjectType,
				contributors: []registeredContributor{{descriptor: repository.Descriptor(), contributor: repository}}}
			w := Work{state: &workState{ctx: bounded, cancel: cancel, tx: tx, binding: spec.Binding, generation: 1,
				feature: raw.Feature, featureInvocation: owner, featureApplying: true, featureApplyCommand: &command,
				otpCommand: &command, lifecycle: &workLifecycle{plan: *raw.Lifecycle},
				execution: &domainExecution{reservation: &reservationState{plan: plan, journal: journalReservation{generation: 1}}}}}
			defer invalidateWork(w)
			if err := configureKernelWork(bounded, w); err != nil {
				t.Fatal(err)
			}
			if mode == "unchecked" {
				w.state.otpCommand = nil
			}
			if mode == "different-original-send" {
				plan.otp.ChallengeID = "AwMDAwMDAwMDAwMDAwMDAw"
			}
			user, applyErr := owner.domain.ApplySignupCreation(bounded, w, owner, command)
			success := mode == "commit" || mode == "rollback" || mode == "foreign-tenant-phone"
			if success {
				if applyErr != nil || user.ID != owner.intent.Identifier.UserID || user.Version != 1 {
					t.Fatal("phone creation failed", applyErr)
				}
				recipient, err := owner.domain.SignupCreationRecipient(bounded, w, owner, command)
				if err != nil || recipient.Suppressed || recipient.Query.UserID != "" || recipient.User != user ||
					recipient.Identifier.ID != owner.intent.Identifier.ID || recipient.Identifier.CanonicalValue != owner.intent.Identifier.CanonicalValue ||
					recipient.Identifier.NormalizationProfile != owner.intent.Identifier.NormalizationProfile ||
					recipient.UserAuthorityVersion != 1 || recipient.IdentifierAuthorityVersion != 1 || recipient.CredentialAuthorityVersion != 1 {
					t.Fatal("new verified phone projection did not preserve original scope", err)
				}
				if err := w.RequireRecipient(bounded, owner, recipient); err != nil {
					t.Fatal("actual newly created recipient failed current authority checks", err)
				}
			} else if applyErr == nil || user != (identity.User{}) || w.state.failed == nil {
				t.Fatal("unconsumed/reused phone created a new account", applyErr)
			}
			commit := success && mode != "rollback"
			if commit {
				if err := tx.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			} else if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			var users, phones, references, bindings int
			if err := pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.users WHERE tenant_id=$1 AND user_id=$2),(SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2),(SELECT count(*) FROM identity.credential_references WHERE tenant_id=$1 AND user_id=$2),(SELECT count(*) FROM identity.registration_bindings WHERE tenant_id=$1)`, string(spec.Binding.TenantID), string(owner.intent.Identifier.UserID)).Scan(&users, &phones, &references, &bindings); err != nil {
				t.Fatal(err)
			}
			wantUsers, wantPhones, wantBindings := 0, 0, 0
			if commit {
				wantUsers, wantPhones, wantBindings = 1, 1, 1
			}
			if mode == "existing-account" || mode == "existing-same-phone" {
				wantUsers = 1
			}
			if mode == "existing-same-phone" {
				wantPhones = 1
			}
			if users != wantUsers || phones != wantPhones || bindings != wantBindings || references != 0 {
				t.Fatal("creation/rollback changed an existing account or escaped transaction", users, phones, bindings, references)
			}
			if mode == "existing-account" || mode == "existing-same-phone" {
				var version string
				if err := pool.Raw().QueryRow(ctx, `SELECT version::text FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, string(spec.Binding.TenantID), string(owner.intent.Identifier.UserID)).Scan(&version); err != nil || version != "7" {
					t.Fatal("existing account was recreated", version, err)
				}
			}
			recoveryTx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer recoveryTx.Rollback(context.Background())
			recoveryWork := Work{state: &workState{ctx: bounded, tx: recoveryTx, binding: spec.Binding, generation: 2}}
			recovery := RecoveryWork{state: &recoveryWorkState{work: recoveryWork, plan: plan, active: true}}
			wantRecovery := RecoveryNotCommitted
			if commit {
				wantRecovery = RecoveryCommitted
			}
			for range 2 {
				status, err := recoverPhoneSignupCreation(bounded, recovery)
				if err != nil || status != wantRecovery {
					t.Fatal("original-command recovery recreated or lost phone registration", status, err)
				}
			}
			if commit {
				var originalUser, originalIdentifier string
				id, _ := base64.RawURLEncoding.DecodeString(string(spec.Binding.CommandID))
				if err := recoveryTx.QueryRow(ctx, `SELECT user_id,identifier_id FROM identity.registration_bindings WHERE tenant_id=$1 AND purpose=$2 AND command_id=$3`, string(spec.Binding.TenantID), spec.Binding.OperationID, id).Scan(&originalUser, &originalIdentifier); err != nil || originalUser != string(owner.intent.Identifier.UserID) || originalIdentifier != string(owner.intent.Identifier.ID) {
					t.Fatal("exact recovery retargeted the original created account", err)
				}
			}
			if err := recoveryTx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
