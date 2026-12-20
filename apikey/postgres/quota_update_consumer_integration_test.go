//go:build integration

package postgres_test

import (
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	envelope "github.com/faustbrian/go-secret-envelope/v2"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
)

func TestGenuineQuotaCapacityReductionControlsNativeDebitAndOriginalRetry(t *testing.T) {
	f := setupNativeConsumer(t)
	installQuota(t, f)
	c := quotaConfiguration(t, f.config, apikey.TokenBucketPolicy{Capacity: 5, RefillAmount: 1, RefillInterval: time.Hour})
	s, record, verification := quotaKey(t, f, c)
	verification.DebitAmount = 2
	admitted, err := s.VerifyAndConsume(f.ctx, verification)
	if err != nil || admitted.Quota == nil || admitted.Quota.Remaining != 3 {
		t.Fatal("genuine original debit", err)
	}
	// Retain a genuine pre-reduction positive publication, without a Valkey
	// runtime. The public codec must invoke this same native debit owner for
	// every later attempt and cannot restore this old allowance as current.
	maintenance, err := apikeypg.NewPermissionReductionStore(s, apikeypg.PermissionReductionStoreConfig{TenantID: baselineTenant, UserID: f.user, ActorID: reductionActor, ActorPolicyNamespace: reductionNamespace})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := keyring.New(c.RetainedEnvelopeKeys)
	if err != nil {
		t.Fatal(err)
	}
	crypto, err := envelope.NewService(keys)
	if err != nil {
		t.Fatal(err)
	}
	primary := &countedCachePrimary{source: s}
	codec, err := apikey.NewPositiveProjectionCodec(apikey.PositiveProjectionConfig{Configuration: c.Configuration, TenantID: baselineTenant, Store: maintenance, Verifier: primary, Authority: s, Crypto: crypto, Clock: c.Clock, Namespace: "quota-reduction-projection", DeploymentEpoch: 1, KeyReference: c.ActiveEnvelopeKeyID, MaximumDuration: c.MaximumDuration, MaximumBytes: 65536})
	if err != nil {
		t.Fatal(err)
	}
	beforeAdmission, beforeResult, err := codec.Begin(f.ctx, verification)
	if err != nil || beforeResult.Quota == nil || beforeResult.Quota.Capacity != 5 {
		t.Fatal("pre-reduction native projection admission", err)
	}
	_, publication, err := codec.Complete(f.ctx, beforeAdmission, nil)
	if err != nil || len(publication.Ciphertext) == 0 {
		t.Fatal("pre-reduction native positive publication", err)
	}
	request := apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, "quota-reduction-original"), KeyID: record.ID, ExpectedVersion: record.Version, Name: record.Name, Permissions: slices.Clone(record.Grant), QuotaCapacity: new(uint64(2)), Network: "192.0.2.44"}
	other, _ := f.register()
	wrong := request
	wrong.Authentication = other
	if out, err := s.Update(f.ctx, wrong); !errors.Is(err, apikey.ErrDenied) || out.Record != nil {
		t.Fatal("wrong owner changed quota")
	}
	stale := request
	stale.ExpectedVersion++
	stale.IdempotencyKey = updateKey(t, "quota-stale-cas")
	if out, err := s.Update(f.ctx, stale); !errors.Is(err, identity.ConflictError{}) || out.Record != nil {
		t.Fatal("stale quota CAS changed policy", err)
	}
	credential := keyCredentialState(t, f, record.ID)
	reduced, err := s.Update(f.ctx, request)
	if err != nil || reduced.Validate(c.Configuration) != nil || reduced.Record == nil || reduced.Quota == nil || reduced.Quota.Capacity != 2 || reduced.Quota.Remaining != 2 || reduced.Quota.RefillAmount != 1 || reduced.Quota.RefillInterval != time.Hour || reduced.Record.Version != record.Version+1 || reduced.Record.AuthorityVersion != record.AuthorityVersion+1 || reduced.Record.RootVersion != record.RootVersion+1 || reduced.ConfigurationAuthority.Version != 2 {
		t.Fatal("quota reduction did not atomically clamp actual native policy", err)
	}
	if credential != keyCredentialState(t, f, record.ID) || reduced.Receipt.Binding.UserID != f.user || reduced.Receipt.Binding.ActorID != identity.ActorID(f.user) {
		t.Fatal("quota update changed credential or actual owner/actor")
	}
	assertUpdateEffects(t, f, reduced, "api_key.updated.v1")
	state := func() string {
		t.Helper()
		var out string
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT capacity_units::text||':'||balance::text||':'||observed_at::text FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, c.Configuration.Spec().ID, string(record.ID)).Scan(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	settled := state()
	if again, err := s.Update(f.ctx, request); err != nil || !reflect.DeepEqual(again, reduced) || state() != settled {
		t.Fatal("quota retry refilled or replaced original safe snapshot", err)
	}
	changed := request
	changed.QuotaCapacity = new(uint64(1))
	if _, err := s.Update(f.ctx, changed); !errors.Is(err, identity.ConflictError{}) || state() != settled {
		t.Fatal("same keyed quota intent changed capacity", err)
	}
	verification.AttemptID = apikey.VerificationAttemptID(commandID(t))
	verification.DebitAmount = 3
	_, denied, err := codec.Begin(f.ctx, verification)
	if !errors.Is(err, apikey.ErrDenied) || denied.Result != nil || denied.State != apikey.VerificationAttemptNotDebited || denied.Quota == nil || denied.Quota.Capacity != 2 || denied.Quota.Remaining != 2 {
		t.Fatal("debit used configuration default instead of applied per-key ceiling", err)
	}
	verification.AttemptID = apikey.VerificationAttemptID(commandID(t))
	verification.DebitAmount = 1
	afterAdmission, _, err := codec.Begin(f.ctx, verification)
	if err != nil {
		t.Fatal("reduced quota projection admission", err)
	}
	debited, _, err := codec.Complete(f.ctx, afterAdmission, publication.Ciphertext)
	if err != nil || debited.Quota == nil || debited.Quota.Capacity != 2 || debited.Quota.Remaining != 1 {
		t.Fatal("native reduced bucket debit", err)
	}
	if primary.calls.Load() != 3 {
		t.Fatal("positive metadata skipped or duplicated native quota attempt")
	}
	metadata := request
	metadata.IdempotencyKey = updateKey(t, "quota-later-permission-update")
	metadata.ExpectedVersion = reduced.Record.Version
	metadata.Permissions = []string{"invoice.read"}
	metadata.QuotaCapacity = nil
	beforeMetadata := state()
	narrowed, err := s.Update(f.ctx, metadata)
	if err != nil || narrowed.Record == nil || narrowed.Quota != nil || state() != beforeMetadata {
		t.Fatal("later permission update reset reduced quota", err)
	}
	expansion := metadata
	expansion.IdempotencyKey = updateKey(t, "quota-expansion-denial")
	expansion.ExpectedVersion = narrowed.Record.Version
	expansion.QuotaCapacity = new(uint64(3))
	if out, err := s.Update(f.ctx, expansion); !errors.Is(err, apikey.ErrDenied) || out.Record != nil || state() != beforeMetadata {
		t.Fatal("quota expansion changed native allowance", err)
	}
	if again, err := s.Update(f.ctx, request); err != nil || !reflect.DeepEqual(again, reduced) || state() != beforeMetadata {
		t.Fatal("historical quota retry acquired current allowance", err)
	}
	verification.AttemptID = apikey.VerificationAttemptID(commandID(t))
	final, err := s.VerifyAndConsume(f.ctx, verification)
	if err != nil || final.Quota == nil || final.Quota.Capacity != 2 || final.Quota.Remaining != 0 {
		t.Fatal("permission update silently restored default capacity", err)
	}
	verification.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := s.VerifyAndConsume(f.ctx, verification); !errors.Is(err, apikey.ErrDenied) || out.Result != nil || out.Quota == nil || out.Quota.Capacity != 2 || out.Quota.Remaining != 0 {
		t.Fatal("exhausted reduced quota granted authority", err)
	}
	issue := func(name string) (apikey.Record, apikey.AtomicVerificationRequest) {
		t.Helper()
		issued, err := s.Create(f.ctx, apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, name), Name: name, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.44"})
		if err != nil {
			t.Fatal(err)
		}
		record, ok := issued.Record()
		if !ok {
			t.Fatal("fresh quota metadata absent")
		}
		wire, err := issued.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		secret, err := apikey.ParseSecret(wire)
		if err != nil {
			t.Fatal(err)
		}
		return record, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: c.Configuration.Spec().ID, ConfigurationRevision: c.Configuration.Spec().Revision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}, DebitAmount: 5}
	}
	emptyRecord, emptyVerification := issue("quota-exhausted-before-reduction")
	if out, err := s.VerifyAndConsume(f.ctx, emptyVerification); err != nil || out.Quota == nil || out.Quota.Remaining != 0 {
		t.Fatal("genuine bucket exhaustion before reduction", err)
	}
	emptyRequest := apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, "quota-no-reset"), KeyID: emptyRecord.ID, ExpectedVersion: emptyRecord.Version, Name: emptyRecord.Name, Permissions: emptyRecord.Grant, QuotaCapacity: new(uint64(1)), Network: "192.0.2.44"}
	if out, err := s.Update(f.ctx, emptyRequest); err != nil || out.Quota == nil || out.Quota.Capacity != 1 || out.Quota.Remaining != 0 {
		t.Fatal("reduction reset an exhausted native allowance", err)
	}
	emptyVerification.AttemptID = apikey.VerificationAttemptID(commandID(t))
	emptyVerification.DebitAmount = 1
	if out, err := s.VerifyAndConsume(f.ctx, emptyVerification); !errors.Is(err, apikey.ErrDenied) || out.Result != nil || out.Quota == nil || out.Quota.Remaining != 0 {
		t.Fatal("reduction manufactured fresh credit", err)
	}
	// An unobserved bucket must remain absent when its required lifecycle write
	// fails; key/quota/configuration and command effects share the original Work.
	absentRecord, absentVerification := issue("quota-absent-before-reduction")
	beforeFailure := metadataState(t, f)
	if _, err := f.pool.Raw().Exec(f.ctx, `CREATE FUNCTION public.reject_quota_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.topic='api_key.updated.v1' THEN RAISE EXCEPTION 'quota required lifecycle unavailable'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_quota_lifecycle BEFORE INSERT ON public.outbox_messages FOR EACH ROW EXECUTE FUNCTION public.reject_quota_lifecycle()`); err != nil {
		t.Fatal(err)
	}
	absentRequest := apikey.UpdateRequest{Authentication: f.caller, IdempotencyKey: updateKey(t, "quota-required-effect-rollback"), KeyID: absentRecord.ID, ExpectedVersion: absentRecord.Version, Name: absentRecord.Name, Permissions: absentRecord.Grant, QuotaCapacity: new(uint64(2)), Network: "192.0.2.44"}
	failed, err := s.Update(f.ctx, absentRequest)
	if err == nil || failed.Record != nil || failed.Quota != nil || failed.Receipt.Outcome == identity.CommitOutcomeCommitted || metadataState(t, f) != beforeFailure {
		t.Fatal("required effect failure retained quota or key mutation", err)
	}
	var rows int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity_api_keys.quotas WHERE tenant_id=$1 AND configuration_id=$2 AND key_id=$3`, baselineTenant, c.Configuration.Spec().ID, string(absentRecord.ID)).Scan(&rows); err != nil || rows != 0 {
		t.Fatal("rollback initialized an absent quota bucket", err)
	}
	if _, err := f.pool.Raw().Exec(f.ctx, `DROP TRIGGER reject_quota_lifecycle ON public.outbox_messages; DROP FUNCTION public.reject_quota_lifecycle()`); err != nil {
		t.Fatal(err)
	}
	absentRequest.IdempotencyKey = updateKey(t, "quota-absent-initial-policy")
	if out, err := s.Update(f.ctx, absentRequest); err != nil || out.Quota == nil || out.Quota.Capacity != 2 || out.Quota.Remaining != 2 {
		t.Fatal("absent quota did not retain original full-bucket default before clamp", err)
	}
	absentVerification.AttemptID = apikey.VerificationAttemptID(commandID(t))
	absentVerification.DebitAmount = 2
	if out, err := s.VerifyAndConsume(f.ctx, absentVerification); err != nil || out.Quota == nil || out.Quota.Capacity != 2 || out.Quota.Remaining != 0 {
		t.Fatal("initialized reduced bucket did not own actual debit", err)
	}
}
