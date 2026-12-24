//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	organization "github.com/faustbrian/go-organization"
	organizationpg "github.com/faustbrian/go-organization/postgres"
)

func TestReferencePostgresOrganizationDeletionHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationDeletion: true, postgresBaseline: true})
}

// The passkey password history replaces the lifecycle predicate; deletion
// extends that replacement instead of the lifecycle step. This graph proves
// the composed histories migrate and boot; the harness runs the HTTPS
// deletion journey only on the email-signin graph, and password/postgres
// consumes a real delete-action proof over the passkey history.
func TestReferencePostgresOrganizationDeletionWithPasskeyPasswordHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{organization: true, organizationLifecycle: true, organizationDeletion: true, passkey: true, postgresBaseline: true})
}

// referenceDeletionPrivacyAdmin is the configured legal-hold administrator.
// Signup allocates it to the next registration once the proof arms it; it is
// never a member of the organization.
const referenceDeletionPrivacyAdmin = "AAAAAAAAAAAAAAAAAAAABA"

var referenceDeletionNextUser struct {
	sync.Mutex
	armed bool
}

type referenceLegalHoldPolicy struct{ revision uint64 }

func (p referenceLegalHoldPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if string(c.Request.Tenant) == otpTenant && string(c.Request.Subject.ID) == referenceDeletionPrivacyAdmin && c.Request.Subject.Kind == authorization.SubjectUser && c.Request.Action == authorization.Action(organization.Update) && c.Request.Resource.Type == "organization.legal-hold" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: authorization.Revision(p.revision)}, nil
}

// referenceDeletionReconciler is the deployment service account that closes
// admitted deletions. It is never a user and holds no membership.
const referenceDeletionReconciler = "reference-deletion-reconciler"

type referenceDeletionClosePolicy struct{ revision uint64 }

func (p referenceDeletionClosePolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	outcome := authorization.Deny
	if string(c.Request.Tenant) == otpTenant && string(c.Request.Subject.ID) == referenceDeletionReconciler && c.Request.Subject.Kind == authorization.SubjectServiceAccount && c.Request.Action == organizationpg.DeletionCloseAction && c.Request.Resource.Type == "organization" {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: authorization.Revision(p.revision)}, nil
}

func referenceDeletionProfile() organization.DeletionPreparationConfig {
	profile := organization.DeletionPreparationConfig{Version: 1, ProofAudience: "reference-organization-lifecycle", ConsumerManifestVersion: "reference-deletion-v1"}
	for _, consumer := range organization.OrganizationDeletionConsumers() {
		profile.Consumers = append(profile.Consumers, organization.DeletionConsumerContract{ID: consumer, Version: 1})
	}
	return profile
}

func configureReferenceOrganizationDeletion(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	c.PasswordVerification.Native.Targets = append(c.PasswordVerification.Native.Targets, passwordpg.ReauthenticationTarget{Purpose: "identity.password.verify", Action: string(organization.Delete), Audience: "reference-organization-lifecycle"})
	c.Organization.Deletion = &reference.OrganizationDeletionConfiguration{
		Primary:    passwordpg.ActionPrimaryConfig{Action: string(organization.Delete), Audience: "reference-organization-lifecycle", MaximumAge: 2 * time.Minute, Transport: session.CredentialBearer},
		Profile:    referenceDeletionProfile(),
		CascadeKey: [32]byte{41},
		Hold:       organization.OrganizationHoldConfig{Profile: organization.OrganizationHoldProfile{Version: 1, TenantID: otpTenant, ActorID: referenceDeletionPrivacyAdmin, AuthorityID: "reference-legal-operator", PolicyVersion: c.Organization.Core.PolicyVersion}, Authorization: referenceLegalHoldPolicy{revision: c.Organization.Core.PolicyVersion}},
		Closure:    reference.OrganizationDeletionClosureConfiguration{ActorID: referenceDeletionReconciler, Authorization: referenceDeletionClosePolicy{revision: c.Organization.Core.PolicyVersion}},
	}
	selectUser := c.PasswordSignup.Native.SelectUser
	c.PasswordSignup.Native.SelectUser = func(ctx context.Context) (identity.UserID, error) {
		referenceDeletionNextUser.Lock()
		armed := referenceDeletionNextUser.armed
		referenceDeletionNextUser.armed = false
		referenceDeletionNextUser.Unlock()
		if armed {
			return referenceDeletionPrivacyAdmin, ctx.Err()
		}
		return selectUser(ctx)
	}
	c.HTTPOrganization.DeletionPlan, c.HTTPOrganization.Delete = true, true
}

func proveReferenceOrganizationDeletionSelection(t *testing.T, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	for _, mode := range []string{"no-lifecycle", "action", "audience", "cookie", "no-native", "cascade-key", "profile-audience", "profile-consumers", "profile-version", "closure-actor", "closure-authorization"} {
		candidate, org := c, *c.Organization
		candidate.Organization = &org
		http := *c.HTTPOrganization
		candidate.HTTPOrganization = &http
		if org.Deletion != nil {
			selected := *org.Deletion
			org.Deletion = &selected
		}
		switch mode {
		case "no-lifecycle":
			org.Lifecycle = nil
			http.Archive, http.Restore = false, false
		case "action":
			org.Deletion.Primary.Action = string(organization.Archive)
		case "audience":
			org.Deletion.Primary.Audience = "other-audience"
		case "cookie":
			org.Deletion.Primary.Transport = session.CredentialCookie
		case "no-native":
			org.Deletion = nil
		case "cascade-key":
			org.Deletion.CascadeKey = [32]byte{}
		case "profile-audience":
			org.Deletion.Profile.ProofAudience = "other-audience"
		case "profile-consumers":
			org.Deletion.Profile.Consumers = org.Deletion.Profile.Consumers[1:]
		case "profile-version":
			org.Deletion.Profile.Version = 2
		case "closure-actor":
			org.Deletion.Closure.ActorID = ""
		case "closure-authorization":
			org.Deletion.Closure.Authorization = nil
		}
		if graph, err := reference.ComposeStores(candidate, deps); err == nil {
			bounded, stop := context.WithTimeout(context.Background(), time.Second)
			_ = graph.Close(bounded)
			stop()
			t.Fatal("invalid deletion dependency accepted", mode)
		}
	}
}

// Every identity, session, action-proof, organization, legal-hold and
// protected transaction owner here is a real public API. The only direct SQL
// moves the archive time past the restoration window.
func proveReferenceOrganizationDeletion(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, messages <-chan string, cookies []*http.Cookie, csrf string) {
	t.Helper()
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	owner := organizationHumanFromSession(t, ctx, sessions, cookies, csrf)
	referenceDeletionNextUser.Lock()
	referenceDeletionNextUser.armed = true
	referenceDeletionNextUser.Unlock()
	admin := registerReferenceOrganizationHuman(t, ctx, client, base, origin, features, workers, messages, "privacy-admin")
	if admin.user != referenceDeletionPrivacyAdmin {
		t.Fatal("the privacy administrator was not allocated", admin.user)
	}
	port, err := features.Organizations()
	if err != nil {
		t.Fatal(err)
	}
	holds, err := features.OrganizationLegalHolds()
	if err != nil {
		t.Fatal(err)
	}
	key := func(value string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte(value))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	created, err := port.Create(ctx, organization.CreateOperationRequest{Authentication: owner.auth, IdempotencyKey: key("deletion-create"), Name: "Deletion organization", Slug: "reference-deletion", CorrelationID: "deletion-setup"}, "127.0.0.1")
	if err != nil || created.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("real deletion setup", err)
	}
	org := created.OrganizationID
	call := func(h organizationTestHuman, path string, body any, requestKey string, device []*http.Cookie) (int, []byte, []*http.Cookie) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		if h.auth.Bearer.Token() != "" {
			r.Header.Set("Authorization", "Bearer "+h.auth.Bearer.Token())
		}
		if requestKey != "" {
			r.Header.Set("Idempotency-Key", requestKey)
		}
		if path == "/v1/session/preauth-issue" {
			r.Header.Set("Origin", origin)
		}
		for _, cookie := range device {
			r.AddCookie(cookie)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		out, readErr := io.ReadAll(io.LimitReader(res.Body, 16385))
		if readErr != nil || res.Body.Close() != nil || len(out) > 16384 || res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("deletion HTTP cleanup/custody")
		}
		return res.StatusCode, out, res.Cookies()
	}
	code, _, device := call(organizationTestHuman{}, "/v1/session/preauth-issue", map[string]string{"method": "password"}, "", nil)
	if code != 200 {
		t.Fatal("deletion device", code)
	}
	proof := func(op organization.Operation) string {
		t.Helper()
		code, wire, _ := call(owner, "/v1/password/verify", map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": string(op), "audience": "reference-organization-lifecycle"}, "", device)
		var out passwordhttp.VerificationResponse
		if code != 200 || json.Unmarshal(wire, &out) != nil || !out.Verified || out.Proof == nil {
			t.Fatal("real deletion action proof", op, code, out.Error)
		}
		return string(out.Proof.ProofID)
	}
	if code, wire, _ := call(owner, "/v1/organization/archive", map[string]any{"organizationID": org, "organizationVersion": 1, "reason": "operator-request", "proofID": proof(organization.Archive)}, "deletion-archive", nil); code != 200 {
		t.Fatal("archive before deletion", code, string(wire))
	}
	// The 30-day restoration window is satisfied by test-only backdating of
	// the archive time before any plan is retained. Each plan captures that
	// same lifecycle_changed_at, so admission's equality check (the plan's
	// archive time against the row's, under the row lock) still holds.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE organization.organizations SET lifecycle_changed_at=clock_timestamp()-interval '31 days' WHERE tenant_id=$1 AND organization_id=$2`, otpTenant, string(org)); err != nil {
		t.Fatal("move the archive past the restoration window", err)
	}
	version := func() uint64 {
		t.Helper()
		v, err := port.GetLifecycle(ctx, organization.ReadRequest{Authentication: owner.auth, OrganizationID: org, CorrelationID: "deletion-version"})
		if err != nil || v.LifecycleState != organization.LifecycleArchived {
			t.Fatal("archived deletion read", err)
		}
		return v.Organization.Version
	}
	plan := func(requestKey string) organizationhttp.DeletionPlanResponse {
		t.Helper()
		code, wire, set := call(owner, "/v1/organization/deletion-plan", map[string]any{"organizationID": org, "organizationVersion": version(), "proofID": proof(organization.Delete)}, requestKey, nil)
		var out organizationhttp.DeletionPlanResponse
		if code != 200 || len(set) != 0 || json.Unmarshal(wire, &out) != nil || out.OrganizationID != org || out.Generation != 1 || len(out.PlanDigest) != 43 {
			t.Fatal("HTTPS deletion plan", code, string(wire))
		}
		return out
	}
	deleteBody := func(p organizationhttp.DeletionPlanResponse, proofID string) map[string]any {
		return map[string]any{"organizationID": org, "organizationVersion": p.OrganizationVersion, "planDigest": p.PlanDigest, "reason": "operator-request", "proofID": proofID}
	}
	remove := func(h organizationTestHuman, body map[string]any, requestKey string) (int, organizationhttp.MutationResponse, []byte) {
		t.Helper()
		code, wire, set := call(h, "/v1/organization/delete", body, requestKey, nil)
		var out organizationhttp.MutationResponse
		if json.Unmarshal(wire, &out) != nil || len(set) != 0 || bytes.Contains(wire, []byte(h.auth.Bearer.Token())) || bytes.Contains(wire, []byte(body["planDigest"].(string))) {
			t.Fatal("deletion response exported custody", string(wire))
		}
		return code, out, wire
	}

	// An uninitialized legal hold is an audited, typed refusal; its keyed
	// retry returns the same refusal.
	first := plan("deletion-plan-uninitialized")
	refusal := deleteBody(first, proof(organization.Delete))
	code, out, wire := remove(owner, refusal, "deletion-uninitialized")
	if code != 409 || out.Error != "hold_uninitialized" || out.Committed || out.Cascade != nil {
		t.Fatal("uninitialized hold admitted deletion", code, string(wire))
	}
	if again, _, replay := remove(owner, refusal, "deletion-uninitialized"); again != code || !bytes.Equal(replay, wire) {
		t.Fatal("the hold refusal changed on replay", again, string(replay))
	}

	// The privacy administrator initializes the hold in Go. Every hold change
	// advances the organization version, so the earlier plan is stale.
	current, err := holds.Get(ctx, organization.OrganizationHoldReadRequest{Authentication: admin.auth, OrganizationID: org, CorrelationID: "deletion-hold-read"})
	if err != nil || current.Record.State != organization.OrganizationHoldUnknown {
		t.Fatal("legal hold read", err)
	}
	if _, err := holds.Change(ctx, organizationpg.OrganizationHoldOperationRequest{Authentication: admin.auth, IdempotencyKey: key("deletion-hold-initialize"), Expected: current.Record, Change: organization.OrganizationHoldInitializeUnheld, Reason: "legal-retention", CorrelationID: "deletion-hold"}, "127.0.0.1"); err != nil {
		t.Fatal("initialize the legal hold", err)
	}
	if code, out, _ := remove(owner, deleteBody(first, proof(organization.Delete)), "deletion-stale"); code != 409 || out.Error != "conflict" || out.Committed {
		t.Fatal("a stale plan was admitted", code)
	}

	// A fresh plan is admitted as deletion-pending; a keyed retry returns the
	// identical result, and restore is refused while the deletion is pending.
	// The plan and its admission share one Idempotency-Key: their native
	// request-key scopes are separate.
	fresh := plan("deletion-current")
	admitted := deleteBody(fresh, proof(organization.Delete))
	code, out, wire = remove(owner, admitted, "deletion-current")
	if code != 200 || !out.Committed || out.Cascade == nil || out.Cascade.CascadeID != fresh.CascadeID || out.Cascade.Generation != 1 || out.Cascade.Status != "deletion-pending" || out.BeforeVersion != fresh.OrganizationVersion || out.AfterVersion != fresh.OrganizationVersion+1 {
		t.Fatal("HTTPS deletion admission", code, string(wire))
	}
	if again, _, replay := remove(owner, admitted, "deletion-current"); again != 200 || !bytes.Equal(replay, wire) {
		t.Fatal("the admission changed on replay", again, string(replay))
	}
	code, wire, _ = call(owner, "/v1/organization/restore", map[string]any{"organizationID": org, "organizationVersion": fresh.OrganizationVersion + 1, "reason": "operator-request", "proofID": proof(organization.Restore)}, "deletion-restore", nil)
	var restored organizationhttp.MutationResponse
	if code != 409 || json.Unmarshal(wire, &restored) != nil || restored.Error != "conflict" || restored.Committed {
		t.Fatal("restore of a pending deletion was not refused as a conflict", code, string(wire))
	}
	var status, cascade string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT o.state,d.cascade_id FROM organization.organizations o JOIN organization.deletion_cascades d USING(tenant_id,organization_id) WHERE o.tenant_id=$1 AND o.organization_id=$2`, otpTenant, string(org)).Scan(&status, &cascade); err != nil || status != "archived" || cascade != string(fresh.CascadeID) {
		t.Fatal("the deletion-pending cascade is not durable", status, cascade, err)
	}
	proveReferenceOrganizationFixtureDelete(t, ctx, referenceOrganizationFixtureDeleter{t: t, f: f, features: features, owner: owner, admin: admin, call: call, device: device}, org)
	proveReferenceOrganizationDeletionClosure(t, ctx, f, features, org, fresh)
	proveReferenceOrganizationDeletionEnableLater(t, ctx, f, c, deps)
}

// Enabling a password history that sorts before the installed delete purpose
// changes that purpose's composed history. The check refuses it as
// MigrationIncompatible instead of letting the earlier replacement drop the
// delete purpose; such a store needs an explicit migration plan.
func proveReferenceOrganizationDeletionEnableLater(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, deps reference.ReferenceDependencies) {
	t.Helper()
	if c.Passkey != nil {
		return
	}
	later := c
	configureReferencePasskey(t, &later)
	stores, err := reference.ComposeStores(later, deps)
	if err != nil {
		t.Fatal("compose the graph with passkey enabled later", err)
	}
	defer func() {
		bounded, stop := context.WithTimeout(context.Background(), time.Second)
		_ = stores.Close(bounded)
		stop()
	}()
	result, err := stores.ReferenceMigrationCheck(ctx, reference.ReferenceMigrationCheckRequest{Modules: []reference.ModuleID{"identity/password/postgres"}})
	if err != nil || len(result.Statuses) != 1 || result.Statuses[0].Compatibility != reference.MigrationIncompatible {
		t.Fatal("enabling passkey after the delete purpose was not refused as incompatible", result, err)
	}
	// Planning the later selection is refused before any step can run, so
	// there is no plan for ReferenceMigrationApply to execute.
	planned, err := stores.ReferenceMigrationPlan(ctx, reference.ReferenceMigrationPlanRequest{Modules: []reference.ModuleID{"identity/password/postgres"}})
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) || len(planned.Plan.Modules) != 0 {
		t.Fatal("planning passkey after the delete purpose was not refused", err)
	}
	var check string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT pg_get_constraintdef(c.oid) FROM pg_catalog.pg_constraint c JOIN pg_catalog.pg_class t ON t.oid=c.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname='identity_password' AND t.relname='reauthentication_records' AND c.conname='reauthentication_consumption_complete'`).Scan(&check); err != nil || !strings.Contains(check, "identity.organization.delete") {
		t.Fatal("the live consumption CHECK lost the delete purpose", err)
	}
}

var referenceDeletionEvidenceKey = func() identity.LifecycleAcknowledgementEvidenceKey {
	k, err := identity.NewLifecycleAcknowledgementEvidenceKey(1, [32]byte{43})
	if err != nil {
		panic(err)
	}
	return k
}()

// The deployment reconciler closes the admitted deletion in Go: it stays
// pending until every manifest consumer acknowledged, then deletes the
// organization once, keeping its slug for the tombstone.
func proveReferenceOrganizationDeletionClosure(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, org organization.ID, plan organizationhttp.DeletionPlanResponse) {
	t.Helper()
	closer, err := features.OrganizationDeletionClosure()
	if err != nil || closer == nil {
		t.Fatal("the selected deletion reconciler is unavailable", err)
	}
	request := organizationpg.DeletionCloseRequest{TenantID: otpTenant, OrganizationID: org, CascadeID: plan.CascadeID, Generation: plan.Generation, CorrelationID: "deletion-close"}
	if got, err := closer.Close(ctx, request); err != nil || got.Status != organization.CascadeDeletionPending {
		t.Fatal("an unacknowledged deletion closed", got.Status, err)
	}
	// Every acknowledgement names the admission's own lifecycle event.
	profile, event, err := closer.AdmissionEvent(ctx, otpTenant, org, plan.CascadeID, plan.Generation)
	if err != nil || profile != identity.LifecycleEventKernelLifecycleSHA256V1 || len(event) != 64 {
		t.Fatal("the admission event is unavailable", profile, err)
	}
	for _, consumer := range organization.OrganizationDeletionConsumers() {
		if consumer == "organization" {
			continue
		}
		ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: identity.CascadeID(plan.CascadeID), Generation: plan.Generation, ConsumerID: consumer, ContractVersion: 1,
			EventProfile: profile, EventID: event, EventSchemaMajor: 1, CheckpointVersion: 3, MutationVersion: 3,
			Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: time.Now().UnixMicro()}, referenceDeletionEvidenceKey)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.pool.Raw().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = closer.Acknowledge(ctx, tx, otpTenant, org, ack); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal("acknowledge", consumer, err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := closer.Close(ctx, request); err != nil || got.Status != organization.CascadeDeletionPending {
		t.Fatal("closed before the organization acknowledged itself", got.Status, err)
	}
	if err := closer.AcknowledgeOrganization(ctx, otpTenant, org, plan.CascadeID, plan.Generation, referenceDeletionEvidenceKey); err != nil {
		t.Fatal("the organization did not acknowledge its own authority", err)
	}
	got, err := closer.Close(ctx, request)
	if err != nil || got.Status != organization.CascadeDeleted || got.Receipt.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a fully acknowledged deletion did not close as deleted", got.Status, err)
	}
	if again, err := closer.Close(ctx, request); err != nil || again.Status != organization.CascadeDeleted {
		t.Fatal("a closed deletion did not answer its closure", again.Status, err)
	}
	var state, name, slug string
	var active int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT o.state,o.name,o.slug,(SELECT count(*)::int FROM organization.memberships m WHERE m.tenant_id=o.tenant_id AND m.organization_id=o.organization_id AND m.state='active') FROM organization.organizations o WHERE o.tenant_id=$1 AND o.organization_id=$2`, otpTenant, string(org)).Scan(&state, &name, &slug, &active); err != nil || state != "deleted" || name != "deleted" || slug != "reference-deletion" || active != 0 {
		t.Fatal("the closed organization is not a tombstone", state, name, slug, active, err)
	}
	t.Log("organization deletion closure proof complete")
}
