//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	authority "github.com/faustbrian/go-authorization/v3/postgres"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	migrationpg "github.com/faustbrian/go-migrations/v3/postgres"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	"github.com/faustbrian/go-organization/postgres/credentialauthority"
)

const archiveActor = "organization-archive-worker"
const archiveNamespace = "organization-archive-maintenance"

// archivePolicy admits only the archive revoker's service actor for its one
// organization, and defers every other decision to the base policy.
type archivePolicy struct {
	base    authorization.Service
	allowed *sync.Map
	denied  *atomic.Bool
	// observe, when set, sees each organization the actor is authorized on.
	observe *atomic.Pointer[func(string)]
	// permission, when set, runs on each API-key permission decision, which
	// verification makes while preparing its attempt, after its pre-checks.
	permission *atomic.Pointer[func()]
	// outage, when set, fails every API-key permission decision.
	outage *atomic.Bool
}

func (p archivePolicy) Evaluate(ctx context.Context, r authorization.Request) (authorization.Decision, error) {
	if hook := p.permission.Load(); hook != nil && r.Subject.Kind == authorization.SubjectAPIKey && r.Resource.Type == "organization-api-key" {
		(*hook)()
	}
	if p.outage.Load() && r.Subject.Kind == authorization.SubjectAPIKey && r.Resource.Type == "organization-api-key" {
		return authorization.Decision{}, errors.New("authorization policy outage")
	}
	if r.Subject.Kind != authorization.SubjectServiceAccount || r.Subject.ID != archiveActor {
		return p.base.Decide(ctx, authorization.DecisionContext{PolicyRevision: 9, Request: r})
	}
	const action = "identity.apikey.organization-archive-revoke"
	if hook := p.observe.Load(); hook != nil && r.Resource.Type == "organization" {
		(*hook)(string(r.Resource.ID))
	}
	allow := ctx.Err() == nil && !p.denied.Load() && r.Tenant == baselineTenant && r.Action == action &&
		(r.Resource.Type == "organization" && p.admits(string(r.Resource.ID)) ||
			r.Resource.Type == "identity.request-admission" && r.Resource.ID == action ||
			r.Resource.Type == "identity.anonymous-flow")
	outcome := authorization.Deny
	if allow {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome}, ctx.Err()
}

func (p archivePolicy) admits(id string) bool {
	_, ok := p.allowed.Load(id)
	return ok
}

type archiveFixture struct {
	native  nativeConsumerFixture
	org     *organizationpg.Service
	primary *apikeypg.Service
	// config and credentials rebuild the primary under another configuration.
	config      apikeypg.ServiceConfig
	credentials *credentialauthority.Repository
	revoker     *apikeypg.OrganizationArchiveRevoker
	id          organization.ID
	allowed     *sync.Map
	members     *sync.Map
	denied      *atomic.Bool
	observe     *atomic.Pointer[func(string)]
	// permission runs inside verification preparation; see archivePolicy.
	permission *atomic.Pointer[func()]
	outage     *atomic.Bool
}

func setupOrganizationArchive(t *testing.T) archiveFixture {
	t.Helper()
	f := setupNativeConsumer(t)
	installOrganizationKeyOwners(t, f)
	steps, err := (apikeypg.OrganizationArchiveMigrationSource{Version: 7110}).Load(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := migrationpg.New(f.db)
	if err != nil {
		t.Fatal(err)
	}
	if backend, err = backend.ForNamespace("identity_api_key_organization_archive"); err != nil {
		t.Fatal(err)
	}
	runner, err := migrations.NewRunner(migrationList(steps), backend)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Up(f.ctx); err != nil {
		t.Fatal("organization archive checkpoint migration", err)
	}
	installMetadataPages(t, f, true)
	subject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	id := organization.ID(subject)
	members := &sync.Map{}
	org, repository, config := organizationKeyOwners(t, f, id, members)
	create, err := org.PrepareCreate(f.ctx, organization.CreateRequest{Authentication: organization.Authentication{TenantID: f.caller.TenantID, Bearer: f.caller.Bearer}, CommandID: commandID(t), ID: id, Slug: "organization-archive", Name: "Archived key owner", CorrelationID: "org-archive-create"}, "192.0.2.21")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := org.Execute(f.ctx, create); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("organization creation", err)
	}
	var denied atomic.Bool
	allowed := &sync.Map{}
	observe := &atomic.Pointer[func(string)]{}
	permission := &atomic.Pointer[func()]{}
	outage := &atomic.Bool{}
	allowed.Store(string(id), true)
	snapshot, err := authorization.NewSnapshot(9, authorization.DenyOverrides, authorization.PolicyDefinition{ID: "organization-archive", Revision: 9, Evaluator: archivePolicy{base: config.Authorization, allowed: allowed, denied: &denied, observe: observe, permission: permission, outage: outage}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if config.Authorization, err = authorization.NewDecisionService(engine); err != nil {
		t.Fatal(err)
	}
	query, admission := *config.Coordinator.QueryPolicy, *config.Coordinator.AdmissionPolicy
	query.Authorization, admission.Authorization = config.Authorization, config.Authorization
	config.Coordinator.QueryPolicy, config.Coordinator.AdmissionPolicy = &query, &admission
	config.RequestKeys.Policy.Authorization = config.Authorization
	primary, err := apikeypg.NewOrganizationService(f.pool, config, repository.CredentialAuthority())
	if err != nil {
		t.Fatal(err)
	}
	if err := primary.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	if _, err := authority.InitializeAuthority(f.ctx, f.pool.Raw(), authority.AuthorityScope{TenantID: baselineTenant, PolicyNamespace: archiveNamespace, SubjectID: archiveActor}, time.Second); err != nil {
		t.Fatal(err)
	}
	revoker, err := apikeypg.NewOrganizationArchiveRevoker(primary, repository.CredentialAuthority(), apikeypg.OrganizationArchiveConfig{TenantID: baselineTenant, ActorID: archiveActor, ActorPolicyNamespace: archiveNamespace, RetentionPolicyVersion: 1, BatchSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	if err := revoker.CheckSchema(f.ctx); err != nil {
		t.Fatal(err)
	}
	return archiveFixture{native: f, org: org, primary: primary, config: config, credentials: repository.CredentialAuthority(), revoker: revoker, id: id, allowed: allowed, members: members, denied: &denied, observe: observe, permission: permission, outage: outage}
}

func (x archiveFixture) issue(t *testing.T, label string) apikey.Record {
	t.Helper()
	return x.issueFor(t, x.id, label)
}

func (x archiveFixture) issueFor(t *testing.T, org organization.ID, label string) apikey.Record {
	t.Helper()
	key, _ := identity.NewIdempotencyKey([]byte("org-archive-" + label))
	issued, err := x.primary.CreateOrganization(x.native.ctx, apikey.OrganizationCreateRequest{CreateRequest: apikey.CreateRequest{Authentication: x.native.caller, IdempotencyKey: key, Name: label, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.21"}, OrganizationID: apikey.OrganizationID(org)})
	if err != nil {
		t.Fatal("organization key issuance", label, err)
	}
	record, ok := issued.Record()
	if !ok {
		t.Fatal("issued organization key metadata absent")
	}
	return record
}

// issueUsable also returns a verification request for the key's secret.
func (x archiveFixture) issueUsable(t *testing.T, label string) (apikey.Record, apikey.AtomicVerificationRequest) {
	t.Helper()
	key, _ := identity.NewIdempotencyKey([]byte("org-archive-usable-" + label))
	issued, err := x.primary.CreateOrganization(x.native.ctx, apikey.OrganizationCreateRequest{CreateRequest: apikey.CreateRequest{Authentication: x.native.caller, IdempotencyKey: key, Name: label, Permissions: []string{"invoice.read"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.21"}, OrganizationID: apikey.OrganizationID(x.id)})
	if err != nil {
		t.Fatal("organization key issuance", label, err)
	}
	record, ok := issued.Record()
	if !ok {
		t.Fatal("issued organization key metadata absent")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(wire)
	if err != nil {
		t.Fatal(err)
	}
	return record, apikey.AtomicVerificationRequest{TenantID: baselineTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret, RequiredPermissions: []string{"invoice.read"}}
}

// Verification is the security boundary, not the revoker: an archive denies
// an organization key at once, before any revocation batch has run.
func TestOrganizationArchiveDeniesVerificationBeforeRevocation(t *testing.T) {
	x := setupOrganizationArchive(t)
	record, request := x.issueUsable(t, "verified")
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := x.primary.VerifyAndConsume(x.native.ctx, request); err != nil || out.Result == nil {
		t.Fatal("active organization key did not verify", err)
	}
	x.setState(t, "archived")
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := x.primary.VerifyAndConsume(x.native.ctx, request); err == nil || out.Result != nil {
		t.Fatal("archived organization's key verified before revocation")
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, record.ID, apikey.KeyActive, record.Version, record.AuthorityVersion)
	if n := archiveLifecycleCount(t, x); n != 0 {
		t.Fatalf("verification denial ran a revocation (%d lifecycle events)", n)
	}
}

func (x archiveFixture) setState(t *testing.T, state string) {
	t.Helper()
	x.setStateFor(t, x.id, state)
}

// createOrganization adds another organization owned by the fixture caller.
func (x archiveFixture) createOrganization(t *testing.T, slug string) organization.ID {
	t.Helper()
	subject, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	id := organization.ID(subject)
	x.members.Store(string(id), true)
	create, err := x.org.PrepareCreate(x.native.ctx, organization.CreateRequest{Authentication: organization.Authentication{TenantID: x.native.caller.TenantID, Bearer: x.native.caller.Bearer}, CommandID: commandID(t), ID: id, Slug: slug, Name: "Archive sweep " + slug, CorrelationID: "org-archive-sweep"}, "192.0.2.21")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := x.org.Execute(x.native.ctx, create); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("organization creation", slug, err)
	}
	return id
}

func (x archiveFixture) setStateFor(t *testing.T, id organization.ID, state string) {
	t.Helper()
	// The organization's own lifecycle trigger advances the credential epoch
	// on archive; the native archive journey is proven in the Reference.
	if _, err := x.native.pool.Raw().Exec(x.native.ctx, `UPDATE organization.organizations SET state=$3,version=version+1 WHERE tenant_id=$1 AND organization_id=$2`, baselineTenant, string(id), state); err != nil {
		t.Fatal("organization lifecycle change", state, err)
	}
}

func (x archiveFixture) revoke(t *testing.T, command identity.CommandID, expected uint64) (apikeypg.OrganizationArchiveResult, error) {
	t.Helper()
	return x.revoker.RevokeArchivedKeys(x.native.ctx, apikeypg.OrganizationArchiveRevocation{CommandID: command, TenantID: baselineTenant, OrganizationID: apikey.OrganizationID(x.id), ExpectedCheckpointVersion: expected})
}

// drain runs batches from checkpoint zero until complete and returns the
// batch count, the keys revoked and the credential epoch.
func (x archiveFixture) drain(t *testing.T) (batches, revoked, epoch uint64) {
	t.Helper()
	for {
		out, err := x.revoke(t, commandID(t), batches)
		if err != nil || out.CheckpointVersion != batches+1 {
			t.Fatalf("archive batch %d: state=%d err=%v", batches+1, out.State, err)
		}
		batches, revoked, epoch = out.CheckpointVersion, revoked+out.Revoked, out.CredentialVersion
		if out.State == apikeypg.OrganizationArchiveComplete {
			return batches, revoked, epoch
		}
	}
}

func archiveLifecycleCount(t *testing.T, x archiveFixture) int {
	t.Helper()
	var n int
	if err := x.native.pool.Raw().QueryRow(x.native.ctx, `SELECT count(*) FROM public.outbox_messages WHERE topic='api_key.organization_archive_revoked.v1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// After an archive advances the organization's credential epoch, bounded
// batches tombstone every key issued before it, exactly once, with the
// lifecycle and audit; a retry replays the original batch. A key issued at
// the current epoch and the creator's own key are untouched, and a restore
// never revives a revoked key.
func TestOrganizationArchiveRevokesEveryStaleKeyInBatches(t *testing.T) {
	x := setupOrganizationArchive(t)
	keys := []apikey.Record{x.issue(t, "first"), x.issue(t, "second"), x.issue(t, "third")}
	userKey := metadataIssue(t, x.native, x.primary, x.native.caller, "org-archive-creator-key")
	// An active organization has no stale key: paging it revokes nothing.
	if batches, revoked, _ := x.drain(t); batches != 2 || revoked != 0 {
		t.Fatalf("active organization paging: batches=%d revoked=%d", batches, revoked)
	}
	x.setState(t, "archived")
	first := commandID(t)
	batch, err := x.revoke(t, first, 0)
	if err != nil || batch.State != apikeypg.OrganizationArchivePending || batch.Revoked != 2 || batch.CheckpointVersion != 1 || batch.CredentialVersion != 2 {
		t.Fatalf("first archive batch: %+v err=%v", batch, err)
	}
	replay, err := x.revoke(t, first, 0)
	if err != nil || replay.Receipt.Binding != batch.Receipt.Binding || replay.Revoked != batch.Revoked || replay.CheckpointVersion != batch.CheckpointVersion {
		t.Fatal("exact retry did not replay the original batch", err)
	}
	if out, err := x.revoke(t, commandID(t), 0); !errors.As(err, &identity.ConflictError{}) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("stale checkpoint advanced another batch", err)
	}
	final, err := x.revoke(t, commandID(t), 1)
	if err != nil || final.State != apikeypg.OrganizationArchiveComplete || final.Revoked != 1 || final.CheckpointVersion != 2 {
		t.Fatalf("final archive batch: %+v err=%v", final, err)
	}
	for _, key := range keys {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, userKey.ID, apikey.KeyActive, userKey.Version, userKey.AuthorityVersion)
	if n := archiveLifecycleCount(t, x); n != 4 {
		t.Fatalf("archive lifecycle events %d, want one per committed batch (4)", n)
	}
	for _, command := range []identity.CommandID{first, final.Receipt.Binding.CommandID} {
		assertAttemptAudit(t, x.native.ctx, x.native.pool, command, "identity.api_key.organization_archive_revoke", audit.OutcomeSucceeded)
	}
	x.setState(t, "active")
	fresh := x.issue(t, "after-restore")
	for _, key := range keys {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	}
	x.setState(t, "archived")
	if batches, revoked, epoch := x.drain(t); batches != 2 || revoked != 1 || epoch != 3 {
		t.Fatalf("second archive run: batches=%d revoked=%d epoch=%d", batches, revoked, epoch)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, fresh.ID, apikey.KeyRevoked, fresh.Version+1, fresh.AuthorityVersion+1)
	for _, key := range keys {
		assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyRevoked, key.Version+1, key.AuthorityVersion+1)
	}
}

// Withdrawn actor policy, a foreign tenant and a missing organization revoke
// nothing and disclose nothing.
func TestOrganizationArchiveDeniesWithoutAuthority(t *testing.T) {
	x := setupOrganizationArchive(t)
	key := x.issue(t, "guarded")
	x.setState(t, "archived")
	x.denied.Store(true)
	if out, err := x.revoke(t, commandID(t), 0); !errors.Is(err, apikey.ErrDenied) || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("withdrawn actor policy revoked keys", err)
	}
	x.denied.Store(false)
	if _, err := x.revoker.RevokeArchivedKeys(x.native.ctx, apikeypg.OrganizationArchiveRevocation{CommandID: commandID(t), TenantID: "other-tenant", OrganizationID: apikey.OrganizationID(x.id)}); !errors.Is(err, apikey.ErrInvalid) {
		t.Fatal("foreign tenant admitted", err)
	}
	if out, err := x.revoker.RevokeArchivedKeys(x.native.ctx, apikeypg.OrganizationArchiveRevocation{CommandID: commandID(t), TenantID: baselineTenant, OrganizationID: "absent-organization"}); err == nil || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("missing organization admitted", err)
	}
	assertStoredKeyState(t, x.native.ctx, x.native.pool, baselineTenant, key.ID, apikey.KeyActive, key.Version, key.AuthorityVersion)
	if n := archiveLifecycleCount(t, x); n != 0 {
		t.Fatalf("denied revocation wrote %d lifecycle events", n)
	}
}
