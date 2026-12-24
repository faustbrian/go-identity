//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
)

func TestReferencePostgresAPIKeyUserDeletionCheckpoint(t *testing.T) {
	fixture := &referenceAPIKeyUserDeletionFixture{policy: &referenceKeyDeletionPolicy{}}
	t.Cleanup(func() {
		if !fixture.proved {
			t.Error("selected API-key deletion checkpoint proof was not completed")
		}
	})
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organizationKey: true, localePreferences: true, apiKeyUserDeletion: fixture, postgresBaseline: true}, true)
}

// TestReferencePostgresAPIKeyRetainedRevisionUserDeletion runs the same
// deletion journey after a retained-revision adoption: the user owns keys of
// both revisions under one configuration ID and every one is revoked.
func TestReferencePostgresAPIKeyRetainedRevisionUserDeletion(t *testing.T) {
	proveReferenceAPIKeyUserDeletionRevision(t, deletionRevisionAdopted)
}

// TestReferencePostgresAPIKeyCurrentRevisionTenantUserDeletion provisions the
// configuration directly at the current revision under a service that selects
// a retained revision. No retained row ever exists, and deletion must still run.
func TestReferencePostgresAPIKeyCurrentRevisionTenantUserDeletion(t *testing.T) {
	proveReferenceAPIKeyUserDeletionRevision(t, deletionRevisionCurrentOnly)
}

func proveReferenceAPIKeyUserDeletionRevision(t *testing.T, mode deletionRevisionMode) {
	fixture := &referenceAPIKeyUserDeletionFixture{policy: &referenceKeyDeletionPolicy{}, revision: mode}
	t.Cleanup(func() {
		if !fixture.proved {
			t.Error("selected API-key revision deletion proof was not completed")
		}
	})
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organizationKey: true, localePreferences: true, apiKeyUserDeletion: fixture, postgresBaseline: true}, true)
}

type deletionRevisionMode uint8

const (
	deletionRevisionNone deletionRevisionMode = iota
	// deletionRevisionAdopted issues two keys at the original revision, adopts
	// a retained revision and issues the third key at the current revision.
	deletionRevisionAdopted
	// deletionRevisionCurrentOnly selects a retained revision of a fresh
	// configuration ID, so its row starts at the current revision with no
	// retained row, and issues every key there.
	deletionRevisionCurrentOnly
)

// selectRetainedRevision recomposes the graph with RetainedRevision selected,
// applies its migration, adopts the tenant when it holds the retained
// revision, starts the graph and returns the new configuration.
func (fixture *referenceAPIKeyUserDeletionFixture) selectRetainedRevision(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig) (reference.StoreConfiguration, *reference.APIKeyService) {
	t.Helper()
	selection := *c.APIKey
	spec := selection.Configuration.Spec()
	if fixture.revision == deletionRevisionCurrentOnly {
		spec.ID += "-current"
	}
	retainedSpec := spec
	retainedSpec.State = apikey.ConfigurationVerifyOnly
	retained, err := apikey.NewConfiguration(retainedSpec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Revision++
	selection.Configuration, err = apikey.NewConfiguration(spec)
	if err != nil {
		t.Fatal(err)
	}
	selection.RetainedRevision = &apikeypg.RetainedRevisionConfig{Configuration: retained, VerifyUntil: time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)}
	c.APIKey = &selection
	stores, selected := composeReferenceAPIKeyGraph(t, c, deps, workers)
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/apikey/postgres"})
	apply.CommandID = "migration_apikey_retained_revision_0001"
	apply.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("api-key-retained-revision-history"))
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("selected retained-revision migration", err)
	}
	if fixture.revision == deletionRevisionAdopted {
		var epoch string
		if err := f.pool.Raw().QueryRow(ctx, `SELECT authority_version::text FROM identity_api_keys.configurations WHERE tenant_id=$1 AND configuration_id=$2`, otpTenant, spec.ID).Scan(&epoch); err != nil {
			t.Fatal(err)
		}
		expected, err := strconv.ParseUint(epoch, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if err := selected.AdoptAPIKeyConfigurationRevision(ctx, otpTenant, expected); err != nil {
			t.Fatal("trusted retained-revision adoption", err)
		}
	}
	if err := selected.Initialize(ctx); err != nil {
		t.Fatal("retained-revision graph startup", err)
	}
	var children int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity_api_keys.retained_revision WHERE tenant_id=$1 AND configuration_id=$2`, otpTenant, spec.ID).Scan(&children); err != nil {
		t.Fatal(err)
	}
	want := 0
	if fixture.revision == deletionRevisionAdopted {
		want = 1
	}
	if children != want {
		t.Fatalf("retained row count %d, want %d", children, want)
	}
	keys, err := selected.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	return c, keys
}

type referenceAPIKeyUserDeletionFixture struct {
	revision         deletionRevisionMode
	originalFeatures reference.FeatureSet
	originalConfig   reference.StoreConfiguration
	cookies          []*http.Cookie
	csrf             string
	proved           bool
	policy           *referenceKeyDeletionPolicy
}

const deletionActor = "reference-key-deletion-worker"
const deletionActorNamespace = "reference-key-deletion-maintenance"

type referenceKeyDeletionPolicy struct {
	subject     atomic.Pointer[identity.UserID]
	denied      atomic.Bool
	beforeAllow func(context.Context) error
}

func (p *referenceKeyDeletionPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	subject := p.subject.Load()
	if subject != nil && c.PolicyRevision == 9 && string(r.Tenant) == otpTenant && r.Subject.Kind == authorization.SubjectServiceAccount && string(r.Subject.ID) == deletionActor && r.Action == "identity.apikey.deletion-revoke" && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(*subject) {
		if p.denied.Load() {
			return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
		}
		if p.beforeAllow != nil {
			if err := p.beforeAllow(ctx); err != nil {
				return authorization.Decision{}, err
			}
		}
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return (referenceOrganizationKeyPolicy{}).Decide(ctx, c)
}

func (fixture *referenceAPIKeyUserDeletionFixture) prove(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, workers []deliverypg.WorkerConfig, features reference.FeatureSet, orgID organization.ID, creator, neighbor apikey.Authentication) {
	t.Helper()
	keys, err := features.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	user, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	creatorToken, err := session.ParseToken(creator.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, creatorToken)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := user.Get(ctx, session.GetRequest{TenantID: otpTenant, Credential: credential})
	if err != nil || !observed.Authenticated {
		t.Fatal("actual key creator bearer", err)
	}
	bindings, err := observed.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	issue := func(label string, actor apikey.Authentication, org apikey.OrganizationID) (apikey.Record, apikey.Secret) {
		t.Helper()
		key, err := identity.NewIdempotencyKey([]byte(label))
		if err != nil {
			t.Fatal(err)
		}
		r := apikey.CreateRequest{Authentication: actor, IdempotencyKey: key, Name: label, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "127.0.0.1"}
		var out apikey.IssuanceResult
		if org != "" {
			out, err = keys.CreateOrganization(ctx, apikey.OrganizationCreateRequest{CreateRequest: r, OrganizationID: org})
		} else {
			out, err = keys.Create(ctx, r)
		}
		if err != nil {
			t.Fatal("genuine key issuance before pending deletion", err)
		}
		record, ok := out.Record()
		if !ok {
			t.Fatal("committed key metadata absent")
		}
		wire, err := out.Reveal()
		if err != nil {
			t.Fatal(err)
		}
		secret, err := apikey.ParseSecret(wire)
		if err != nil {
			t.Fatal(err)
		}
		return record, secret
	}
	var owned []apikey.Record
	var secrets []apikey.Secret
	for i, label := range []string{"delete-owned-a", "delete-owned-b", "delete-owned-c"} {
		// The adopted journey issues the first two keys at the original
		// revision; every later key, and the other modes, use the selected graph.
		if fixture.revision == deletionRevisionAdopted && i == 2 || fixture.revision == deletionRevisionCurrentOnly && i == 0 {
			c, keys = fixture.selectRetainedRevision(t, ctx, f, c, deps, workers)
		}
		r, s := issue(label, creator, "")
		owned = append(owned, r)
		secrets = append(secrets, s)
	}
	if fixture.revision == deletionRevisionAdopted && (owned[0].ConfigurationRevision != owned[1].ConfigurationRevision || owned[2].ConfigurationRevision != owned[0].ConfigurationRevision+1 || owned[2].ConfigurationID != owned[0].ConfigurationID) {
		t.Fatal("adopted journey did not own keys of both revisions under one configuration")
	}
	orgRecord, orgSecret := issue("creator-independent-organization", creator, apikey.OrganizationID(orgID))
	neighborRecord, neighborSecret := issue("unaffected-neighbor", neighbor, "")
	row := func(id apikey.KeyID) []byte {
		t.Helper()
		var wire []byte
		if err := f.pool.Raw().QueryRow(ctx, `SELECT record FROM identity_api_keys.keys WHERE tenant_id=$1 AND key_id=$2`, otpTenant, string(id)).Scan(&wire); err != nil {
			t.Fatal(err)
		}
		return wire
	}
	orgBefore, neighborBefore := row(orgRecord.ID), row(neighborRecord.ID)
	verify := func(record apikey.Record, secret apikey.Secret, allow bool) {
		t.Helper()
		out, err := keys.VerifyAndConsume(ctx, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandIDForReference(t)), TenantID: otpTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}})
		if allow {
			if err != nil || out.Result == nil || !out.Result.Owner.SameIdentity(record.Owner) {
				t.Fatal("independent key denied", err)
			}
		} else if err == nil || out.Result != nil || out.Validate() != nil {
			t.Fatal("pending/deleted user key retained verification authority", err)
		}
	}
	verify(owned[0], secrets[0], true)
	if fixture.revision == deletionRevisionAdopted {
		// Original-revision keys keep verifying through the adopted graph.
		verify(owned[1], secrets[1], true)
		verify(owned[2], secrets[2], true)
	}
	verify(orgRecord, orgSecret, true)
	verify(neighborRecord, neighborSecret, true)
	installReferenceLocaleDeletion(t, ctx, f)
	csrf, err := session.ParseCSRFToken(fixture.csrf)
	if err != nil || len(fixture.cookies) != 1 {
		t.Fatal("genuine original cookie/CSRF absent", err)
	}
	scope, contracts := admitReferenceLocaleDeletion(t, ctx, f, fixture.originalFeatures, fixture.originalConfig, bindings.UserID, bearer.NewBearerCredential(fixture.cookies[0].Value), csrf)
	// Admission already denies current USER credentials before the consumer
	// rewrites any key, and never derives organization lifetime from its creator.
	verify(owned[0], secrets[0], false)
	verify(orgRecord, orgSecret, true)
	verify(neighborRecord, neighborSecret, true)
	for _, record := range owned {
		if !bytes.Contains(row(record.ID), []byte(`"Status":1`)) {
			t.Fatal("immediate denial was confused with durable revocation")
		}
	}
	evidence, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{0x73})
	if err != nil {
		t.Fatal(err)
	}
	config := apikeypg.DeletionConfig{TenantID: otpTenant, ActorID: deletionActor, ActorPolicyNamespace: deletionActorNamespace, ConsumerContract: contracts["identity/apikey"], RetentionPolicyVersion: 1, BatchSize: 2, CurrentEvidenceKeyVersion: 5, RetainedEvidenceKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: evidence}}
	selection := kernel.DeletionConsumerSelection{ID: "identity/apikey", Contract: config.ConsumerContract, RetentionPolicyVersion: 1}
	tx, err := f.pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := kernel.LockDeletionConsumerAdmission(ctx, tx, scope, selection)
	_ = tx.Rollback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	request := apikey.DeletionKeyCommand{CommandID: commandIDForReference(t), OriginalCommandID: admission.CommandID, TenantID: scope.TenantID, UserID: scope.UserID, CascadeID: scope.CascadeID, Generation: scope.Generation, UserVersion: admission.UserVersion, AuthorityVersion: admission.AuthorityVersion, PrivacyEpoch: admission.PrivacyEpoch}
	keySelection := *c.APIKey
	keySelection.Deletion = &config
	c.APIKey = &keySelection
	fixture.policy.subject.Store(&scope.UserID)
	actorScope := authority.AuthorityScope{TenantID: otpTenant, PolicyNamespace: deletionActorNamespace, SubjectID: deletionActor}
	_, err = authority.InitializeAuthority(ctx, f.pool.Raw(), actorScope, time.Second)
	if err != nil {
		t.Fatal("native worker authority", err)
	}
	advanceActor := func(call context.Context) error {
		store, err := authority.NewAuthorityStore(f.pool.Raw(), time.Second)
		if err != nil {
			return err
		}
		current, err := store.Get(call, actorScope)
		if err != nil {
			return err
		}
		next, err := authority.AdvanceAuthority(call, f.pool.Raw(), actorScope, current.Version, time.Second)
		if err != nil {
			return err
		}
		if next.Version != current.Version+1 {
			return errors.New("service epoch did not advance exactly once")
		}
		return nil
	}
	var advanceOnAllow atomic.Bool
	fixture.policy.beforeAllow = func(call context.Context) error {
		if advanceOnAllow.Swap(false) {
			return advanceActor(call)
		}
		return nil
	}
	stores, selected := composeReferenceAPIKeyGraph(t, c, deps, workers)
	apply := applyRequest(t, ctx, stores, []reference.ModuleID{"identity/apikey/postgres"})
	apply.CommandID = "migration_apikey_deletion_checkpoint_0001"
	apply.IdempotencyKey, _ = identity.NewIdempotencyKey([]byte("api-key-deletion-checkpoint-history"))
	if out, err := stores.ReferenceMigrationApply(ctx, apply); err != nil || out.Result.State() != reference.MigrationApplied {
		t.Fatal("selected checkpoint migration", err)
	}
	if err := selected.Initialize(ctx); err != nil {
		t.Fatal("selected deletion owner startup", err)
	}
	worker, err := selected.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	application, err := kernel.NewDeletionConsumerApplication(f.pool, kernel.DeletionConsumerApplicationConfig{Selection: selection, Completion: worker, MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if ack, err := application.Apply(ctx, scope); err == nil || ack != (identity.LifecycleAcknowledgementRecordV1{}) {
		t.Fatal("uncommitted key checkpoint acknowledged")
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	if out, err := worker.ContributeDeletionKeys(ctx, request); err != nil || !out.Held || out.State != apikey.DeletionKeysPending || out.Acknowledgement.Valid() {
		t.Fatal("hold did not preserve pending keys", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(scope.UserID)); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*apikey.DeletionKeyCommand){func(r *apikey.DeletionKeyCommand) { r.TenantID = "foreign" }, func(r *apikey.DeletionKeyCommand) { r.UserID = "neighbor" }, func(r *apikey.DeletionKeyCommand) { r.CascadeID = "AQEBAQEBAQEBAQEBAQEBAQ" }, func(r *apikey.DeletionKeyCommand) { r.Generation = 2 }, func(r *apikey.DeletionKeyCommand) { r.OriginalCommandID = commandIDForReference(t) }, func(r *apikey.DeletionKeyCommand) { r.UserVersion++ }} {
		wrong := request
		wrong.CommandID = commandIDForReference(t)
		change(&wrong)
		if out, err := worker.ContributeDeletionKeys(ctx, wrong); err == nil || out.Acknowledgement.Valid() {
			t.Fatal("wrong original deletion scope admitted key changes")
		}
	}
	// Required effect failure must roll back both key tombstones and progress.
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_key_deletion_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.action='identity.api_key.deletion_revoke' THEN RAISE EXCEPTION 'injected required effect failure'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_key_deletion_audit BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION public.reject_key_deletion_audit()`); err != nil {
		t.Fatal(err)
	}
	failed := request
	failed.CommandID = commandIDForReference(t)
	if out, err := worker.ContributeDeletionKeys(ctx, failed); err == nil || out.Acknowledgement.Valid() {
		t.Fatal("required effect failure published deletion checkpoint")
	}
	if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_key_deletion_audit ON audit.records; DROP FUNCTION public.reject_key_deletion_audit()`); err != nil {
		t.Fatal(err)
	}
	for _, record := range owned {
		if !bytes.Contains(row(record.ID), []byte(`"Status":1`)) {
			t.Fatal("rolled-back key checkpoint left a tombstone")
		}
	}
	staleActor := request
	staleActor.CommandID = commandIDForReference(t)
	advanceOnAllow.Store(true)
	if out, err := worker.ContributeDeletionKeys(ctx, staleActor); err == nil || out.Acknowledgement.Valid() {
		t.Fatal("stale observed actor epoch admitted a new mutation")
	}
	if advanceOnAllow.Load() {
		t.Fatal("stale-epoch proof did not reach actual service authorization")
	}
	for _, record := range owned {
		if !bytes.Contains(row(record.ID), []byte(`"Status":1`)) {
			t.Fatal("stale service epoch left a key tombstone")
		}
	}
	first, err := worker.ContributeDeletionKeys(ctx, request)
	if err != nil || first.State != apikey.DeletionKeysPending || first.Revoked != 2 || first.CheckpointVersion != 1 || first.Acknowledgement.Valid() {
		t.Fatal("bounded first key batch did not remain pending", err)
	}
	partialRows := make([][]byte, len(owned))
	for i, record := range owned {
		partialRows[i] = row(record.ID)
	}
	if err := advanceActor(ctx); err != nil {
		t.Fatal("authorized service epoch advance", err)
	}
	retry, err := worker.ContributeDeletionKeys(ctx, request)
	if err != nil || retry.Receipt.Binding != first.Receipt.Binding || retry.CheckpointVersion != first.CheckpointVersion || retry.Revoked != first.Revoked || retry.Acknowledgement.Valid() {
		t.Error("original partial retry after service epoch advance lost the original checkpoint", err)
	}
	for i, record := range owned {
		if !bytes.Equal(partialRows[i], row(record.ID)) {
			t.Fatal("metadata-only partial retry rewrote a key")
		}
	}
	if ack, err := application.Apply(ctx, scope); err == nil || ack != (identity.LifecycleAcknowledgementRecordV1{}) {
		t.Fatal("partial key batch acknowledged full deletion")
	}
	stale := request
	stale.CommandID = commandIDForReference(t)
	if out, err := worker.ContributeDeletionKeys(ctx, stale); !errors.Is(err, identity.ConflictError{}) || out.Acknowledgement.Valid() {
		t.Fatal("stale checkpoint advanced another batch", err)
	}
	second := request
	second.CommandID = commandIDForReference(t)
	second.ExpectedCheckpointVersion = 1
	final, err := worker.ContributeDeletionKeys(ctx, second)
	if err != nil || final.State != apikey.DeletionKeysApplied || final.Revoked != 1 || final.CheckpointVersion != 2 || !final.Acknowledgement.Valid() {
		t.Fatal("final user-key checkpoint absent", err)
	}
	finalRows := make([][]byte, len(owned))
	for i, record := range owned {
		finalRows[i] = row(record.ID)
	}
	if err := advanceActor(ctx); err != nil {
		t.Fatal("authorized service epoch advance", err)
	}
	again, err := worker.ContributeDeletionKeys(ctx, second)
	if err != nil || again.Acknowledgement.Record() != final.Acknowledgement.Record() || again.Receipt.Binding != final.Receipt.Binding {
		t.Error("original terminal retry after service epoch advance lost the original checkpoint", err)
	}
	for i, record := range owned {
		if !bytes.Equal(finalRows[i], row(record.ID)) {
			t.Fatal("metadata-only terminal retry rewrote a key")
		}
	}
	fixture.policy.denied.Store(true)
	if out, err := worker.ContributeDeletionKeys(ctx, second); err == nil || out.Acknowledgement.Valid() {
		t.Fatal("current service policy withdrawal disclosed original completion")
	}
	fixture.policy.denied.Store(false)
	foreignConfig := config
	foreignConfig.ActorID = "foreign-key-deletion-worker"
	if _, err := authority.InitializeAuthority(ctx, f.pool.Raw(), authority.AuthorityScope{TenantID: otpTenant, PolicyNamespace: deletionActorNamespace, SubjectID: authorization.SubjectID(foreignConfig.ActorID)}, time.Second); err != nil {
		t.Fatal(err)
	}
	foreignComposition := c
	foreignKeys := *c.APIKey
	foreignKeys.Deletion = &foreignConfig
	foreignComposition.APIKey = &foreignKeys
	_, foreignFeatures := composeReferenceAPIKeyGraph(t, foreignComposition, deps, workers)
	if err := foreignFeatures.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	foreignWorker, err := foreignFeatures.APIKeys()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := foreignWorker.ContributeDeletionKeys(ctx, second); !errors.Is(err, apikey.ErrDenied) || out.Acknowledgement.Valid() {
		t.Fatal("foreign service authority disclosed the original checkpoint", err)
	}
	firstBytes, err := base64.RawURLEncoding.DecodeString(string(request.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := base64.RawURLEncoding.DecodeString(string(second.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var effects, outbox int
	var checkpoint string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND key_id=$2),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE tenant_id=$1 AND command_id IN($3::bytea,$4::bytea)),
 (SELECT version::text FROM identity_api_keys.deletion_checkpoints WHERE tenant_id=$1 AND cascade_id=$5 AND generation=1)`, otpTenant, string(scope.UserID), firstBytes, secondBytes, string(scope.CascadeID)).Scan(&effects, &outbox, &checkpoint); err != nil || effects != 2 || outbox != 2 || checkpoint != "2" {
		t.Fatal("retry/denial repeated native effects or canonical lifecycle", err)
	}
	for i, record := range owned {
		if !bytes.Contains(row(record.ID), []byte(`"Status":2`)) {
			t.Fatal("user-owned key was not durably revoked")
		}
		verify(record, secrets[i], false)
	}
	if !bytes.Equal(orgBefore, row(orgRecord.ID)) || !bytes.Equal(neighborBefore, row(neighborRecord.ID)) {
		t.Fatal("user deletion changed organization or neighbor key rows")
	}
	verify(orgRecord, orgSecret, true)
	verify(neighborRecord, neighborSecret, true)
	applied, err := application.Apply(ctx, scope)
	if err != nil || applied != final.Acknowledgement.Record() {
		t.Fatal("committed exact API-key owner checkpoint not acknowledged", err)
	}
	var acknowledged int
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.deletion_consumers WHERE tenant_id=$1 AND cascade_id=$2 AND acknowledgement_digest IS NOT NULL),state FROM identity.deletion_cascades WHERE tenant_id=$1 AND cascade_id=$2`, otpTenant, string(scope.CascadeID)).Scan(&acknowledged, &state); err != nil || acknowledged != 1 || state != "pending" {
		t.Fatal("key checkpoint touched another consumer or terminalized identity", err)
	}
	// A hold after the committed completion never hides it: the exact final
	// retry returns the identical acknowledgement, marked held, and the
	// application still reads the same record.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=true,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(scope.UserID)); err != nil {
		t.Fatal("hold after completion", err)
	}
	if held, err := worker.ContributeDeletionKeys(ctx, second); err != nil || !held.Held || held.State != apikey.DeletionKeysApplied || held.Acknowledgement.Record() != final.Acknowledgement.Record() {
		t.Fatalf("held repeat hid the committed completion: %+v err=%v", held, err)
	}
	if reapplied, err := application.Apply(ctx, scope); err != nil || reapplied != final.Acknowledgement.Record() {
		t.Fatal("held repeat changed the applied acknowledgement", err)
	}
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.users SET legal_hold=false,legal_hold_version=legal_hold_version+1 WHERE tenant_id=$1 AND user_id=$2`, otpTenant, string(scope.UserID)); err != nil {
		t.Fatal("release hold", err)
	}
	// Once the final batch's evidence is purged past its retry horizon, its
	// exact retry reports the horizon and starts no command; completion reads
	// the deletion checkpoint, not that evidence.
	if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM identity_api_keys.command_effects WHERE tenant_id=$1 AND command_id=$2`, otpTenant, string(second.CommandID)); err != nil {
		t.Fatal(err)
	}
	var commandsBefore, commandsAfter int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands`).Scan(&commandsBefore); err != nil {
		t.Fatal(err)
	}
	if out, err := worker.ContributeDeletionKeys(ctx, second); !errors.Is(err, apikeypg.ErrRetryHorizonExpired) || out.Acknowledgement.Valid() {
		t.Fatal("purged deletion batch retry did not report the retry horizon", err)
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands`).Scan(&commandsAfter); err != nil || commandsAfter != commandsBefore {
		t.Fatal("purged deletion batch retry started a command", commandsBefore, commandsAfter, err)
	}
	if reapplied, err := application.Apply(ctx, scope); err != nil || reapplied != final.Acknowledgement.Record() {
		t.Fatal("purging batch evidence changed the committed acknowledgement", err)
	}
	if err := stores.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := worker.ContributeDeletionKeys(ctx, second); !errors.Is(err, identity.UnavailableError{}) || out.Acknowledgement.Valid() {
		t.Fatal("closed graph retained key cleanup authority", err)
	}
	fixture.proved = true
}
