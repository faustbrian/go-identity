//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
)

func TestUserAnonymizeKeyRetainsOriginalIntentPostgres(t *testing.T) {
	ctx, pool := lifecyclePositionDatabase(t)
	base := PrivacyExportMigrationSource{Base: StatusMigrationSource{Base: MigrationSource{}, Version: 10}, Version: 11}
	credentials := CredentialMigrationSource{Base: base, Version: 12}
	fence := UserAnonymizeFenceMigrationSource{Base: credentials, Version: 13, ValidationVersion: 14}
	cascade := UserAnonymizeCascadeMigrationSource{Base: fence, Version: 15}
	history := RequestKeyPreparationMigrationSource{Base: RequestKeyMigrationSource{Base: cascade, Version: 16}, Version: 17}
	installUnlinkPreparationHistory(t, ctx, pool, history)
	if _, err := pool.Raw().Exec(ctx, `CREATE TABLE public.identity_test_audits(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
CREATE TABLE public.identity_test_lifecycle(event_id text PRIMARY KEY,command_id text NOT NULL UNIQUE);
INSERT INTO identity.users
 (tenant_id,user_id,status,version,authority_version,privacy_epoch,legal_hold,legal_hold_version,privacy_disposition) VALUES
 ('test-tenant','test-admin','active',1,1,1,false,1,'idle'),
 ('test-tenant','target-user','active',3,5,7,true,9,'idle'),
 ('test-tenant','other-target','active',13,15,17,false,19,'idle');`); err != nil {
		t.Fatal("anonymization key fixture", err)
	}
	repository, err := NewRepository(pool, Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	denyTarget, denyAdmission := false, false
	targetChecks, admissionChecks := 0, 0
	var expectedTarget identity.UserID
	policy := CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 3, Authorization: queryDecision(func(call context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
		if _, bounded := call.Deadline(); !bounded {
			t.Error("anonymization key policy has no deadline")
		}
		r := dc.Request
		revision := authorization.Revision(3)
		if r.Resource.Type == "identity.request-admission" {
			revision = 9
		}
		if dc.PolicyRevision != revision || r.Tenant != "test-tenant" || r.Subject.ID != "test-admin" ||
			r.Subject.Kind != authorization.SubjectUser || r.Action != identity.UserAnonymizeOperation {
			return authorization.Decision{Outcome: authorization.Deny, Revision: revision}, nil
		}
		denied := true
		switch r.Resource.Type {
		case "identity.user":
			targetChecks++
			denied = denyTarget || r.Resource.ID != authorization.ResourceID(expectedTarget)
		case "identity.request-admission":
			admissionChecks++
			denied = denyAdmission || r.Resource.ID != authorization.ResourceID(identity.UserAnonymizeOperation)
		}
		outcome := authorization.Allow
		if denied {
			outcome = authorization.Deny
		}
		return authorization.Decision{Outcome: outcome, Revision: revision}, nil
	})}
	requestKeyPolicy := policy
	requestKeyPolicy.PolicyVersion = 9
	requestKeys, err := NewRequestKeyConfig("anonymization-original", [32]byte{3}, requestKeyPolicy)
	if err != nil {
		t.Fatal(err)
	}
	config := CoordinatorConfig{IssuanceWithoutPrivacy: true, MaximumDuration: 2 * time.Second, LeaseDuration: 5 * time.Second,
		CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, AdmissionPolicy: &policy, QueryPolicy: &policy}
	newService := func(config CoordinatorConfig) *UserAnonymizeService[struct{}] {
		t.Helper()
		registry, err := NewContributorRegistry([]Contributor{repository, &domainAuditPhase{}, &domainLifecyclePhase{}})
		if err != nil {
			t.Fatal(err)
		}
		coordinator, err := NewCoordinatorWithRequestKeys(pool, registry, config, requestKeys)
		if err != nil {
			t.Fatal(err)
		}
		service, err := NewUserAnonymizeService(coordinator, repository, UserAnonymizeServiceConfig[struct{}]{
			RetentionPolicyVersion: 11, MaximumCascadeDuration: time.Hour, ConsumerContracts: testUserAnonymizeContracts(),
			PreparePassword: func(context.Context, identity.Command, struct{}) (UserAnonymizePasswordAdmission, error) {
				t.Fatal("key preparation attempted password admission")
				return nil, identity.UnavailableError{}
			},
			AdvanceFactor: func(context.Context, UserAnonymizeAuthorityWork) error {
				t.Fatal("key preparation attempted factor mutation")
				return identity.UnavailableError{}
			},
			AdvancePasskey: func(context.Context, UserAnonymizeAuthorityWork) error {
				t.Fatal("key preparation attempted passkey mutation")
				return identity.UnavailableError{}
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	key := func(raw string) identity.IdempotencyKey {
		t.Helper()
		value, err := identity.NewIdempotencyKey([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	caller := func(user identity.UserID) authorization.DecisionContext {
		expectedTarget = user
		return authorization.DecisionContext{PolicyRevision: 3, Request: authorization.Request{
			Subject: authorization.Subject{ID: "test-admin", Kind: authorization.SubjectUser}, Tenant: "test-tenant",
			Action: identity.UserAnonymizeOperation, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)},
		}}
	}
	snapshot := func() string {
		t.Helper()
		var value string
		if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(u) ORDER BY tenant_id,user_id)::text FROM identity.users u`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	assertEffects := func(mappings int, users string) {
		t.Helper()
		var gotMappings, artifacts int
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.request_key_mappings),
 (SELECT count(*) FROM identity.identity_command_id_claims)+(SELECT count(*) FROM identity.commands)+
 (SELECT count(*) FROM identity.user_anonymize_cascades)+(SELECT count(*) FROM identity.user_anonymize_consumers)+
 (SELECT count(*) FROM public.identity_test_audits)+(SELECT count(*) FROM public.identity_test_lifecycle)`).Scan(&gotMappings, &artifacts); err != nil {
			t.Fatal("anonymization preparation effects", err)
		}
		if gotMappings != mappings || artifacts != 0 || snapshot() != users {
			t.Fatal("key preparation changed primary, journal, cascade or audit/outbox state", gotMappings, artifacts)
		}
	}
	storedOriginal := func() [5]string {
		t.Helper()
		var row [5]string
		if err := pool.Raw().QueryRow(ctx, `SELECT encode(command_id,'hex'),fingerprint_key_version::text,encode(fingerprint,'hex'),
 encode(request_preparation_identity,'hex'),encode(request_preparation_ciphertext,'hex')
 FROM identity.request_key_mappings WHERE namespace=$1 AND route_id=$2`, requestKeys.Namespace, identity.UserAnonymizeOperation).
			Scan(&row[0], &row[1], &row[2], &row[3], &row[4]); err != nil {
			t.Fatal("original anonymization custody readback", err)
		}
		return row
	}

	service := newService(config)
	input := UserAnonymizeKeyRequest{IdempotencyKey: key("anonymization-original"), UserID: "target-user", Reason: "retention-expired", PolicyID: "privacy-policy"}
	before := snapshot()
	first, err := service.ResolveUserAnonymizeKey(ctx, input, caller(input.UserID))
	if err != nil {
		t.Fatal("first authorized anonymization key", err)
	}
	got, ok := first.UserAnonymize()
	if !ok || got.Binding.CommandID == "" {
		t.Fatal("key preparation returned no typed original command")
	}
	want := anonymizationProofIntent()
	want.Binding.CommandID = got.Binding.CommandID
	want.Binding.CorrelationID = string(got.Binding.CommandID)
	want.ConsumerManifestSHA256 = service.manifest
	if got != want || targetChecks == 0 || admissionChecks == 0 {
		t.Fatal("key preparation did not retain exact original versions, intent and correlation under both permissions")
	}
	if _, err := UserAnonymizeProofDigest(first); err != nil {
		t.Fatal("prepared original cannot bind native proof", err)
	}
	original := storedOriginal()
	if original[1] != "1" || original[3] == "" || original[4] == "" {
		t.Fatal("original anonymization lacks retained-key preparation custody")
	}
	assertEffects(1, before)

	for _, change := range []struct{ name, sql string }{
		{"changed-primary", `UPDATE identity.users SET version=23,authority_version=25,privacy_epoch=27,legal_hold=false,legal_hold_version=29 WHERE tenant_id='test-tenant' AND user_id='target-user'`},
		{"pending-primary", `UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending' WHERE tenant_id='test-tenant' AND user_id='target-user'`},
	} {
		if _, err := pool.Raw().Exec(ctx, change.sql); err != nil {
			t.Fatal(change.name, err)
		}
		current := snapshot()
		config.CurrentFingerprintKeyVersion = 2
		config.RetainedFingerprintKeys = map[uint32][32]byte{1: {1}, 2: {2}}
		restarted := newService(config)
		again, err := restarted.ResolveUserAnonymizeKey(ctx, input, caller(input.UserID))
		retained, typed := again.UserAnonymize()
		if err != nil || !typed || retained != want || storedOriginal() != original {
			t.Fatal(change.name, "restart or key rotation recaptured current target state instead of the original", err)
		}
		assertEffects(1, current)
		service = restarted
	}
	before = snapshot()
	for _, changed := range []UserAnonymizeKeyRequest{
		{IdempotencyKey: input.IdempotencyKey, UserID: input.UserID, Reason: "other-reason", PolicyID: input.PolicyID},
		{IdempotencyKey: input.IdempotencyKey, UserID: "other-target", Reason: input.Reason, PolicyID: input.PolicyID},
	} {
		result, err := service.ResolveUserAnonymizeKey(ctx, changed, caller(changed.UserID))
		if _, conflict := errors.AsType[identity.ConflictError](err); !conflict || result != (identity.Command{}) {
			t.Fatal("same-key changed intent disclosed or replaced original anonymization", err)
		}
	}
	denyTarget = true
	beforeAdmission := admissionChecks
	for _, raw := range []string{"anonymization-original", "anonymization-denied-target"} {
		denied := input
		denied.IdempotencyKey = key(raw)
		result, err := service.ResolveUserAnonymizeKey(ctx, denied, caller(denied.UserID))
		if _, forbidden := errors.AsType[identity.ForbiddenError](err); !forbidden || result != (identity.Command{}) {
			t.Fatal("current target-policy denial disclosed or allocated original anonymization", err)
		}
	}
	if admissionChecks != beforeAdmission {
		t.Fatal("request-key admission ran before current target authorization")
	}
	denyTarget, denyAdmission = false, true
	for _, raw := range []string{"anonymization-original", "anonymization-denied-admission"} {
		denied := input
		denied.IdempotencyKey = key(raw)
		result, err := service.ResolveUserAnonymizeKey(ctx, denied, caller(denied.UserID))
		if _, forbidden := errors.AsType[identity.ForbiddenError](err); !forbidden || result != (identity.Command{}) {
			t.Fatal("current request-admission denial disclosed or allocated original anonymization", err)
		}
	}
	denyAdmission = false
	fresh := input
	fresh.IdempotencyKey = key("anonymization-pending-fresh")
	result, err := service.ResolveUserAnonymizeKey(ctx, fresh, caller(fresh.UserID))
	if _, forbidden := errors.AsType[identity.ForbiddenError](err); !forbidden || result != (identity.Command{}) {
		t.Fatal("new key prepared an ineligible pending target", err)
	}
	if storedOriginal() != original {
		t.Fatal("conflict or current policy denial changed original preparation custody")
	}
	assertEffects(1, before)
}
