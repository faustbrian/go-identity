//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/impersonation"
	impersonationpg "github.com/faustbrian/go-identity/impersonation/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

func TestReferencePostgresImpersonationTypedGoOnly(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, impersonationTyped: true,
	}, true)
}

func configureReferenceImpersonationTyped(t *testing.T, c *reference.StoreConfiguration, origin string, disclosure authorization.Service) {
	t.Helper()
	configureReferenceImpersonation(t, c, origin)
	startCustody := c.HTTPImpersonation.KeyedStart
	c.HTTPImpersonation = nil
	c.Impersonation.Denial = true
	c.Impersonation.Inventory = &reference.ImpersonationInventoryConfiguration{
		CursorKey: [32]byte{0xe3}, AuditMaximumDuration: 100 * time.Millisecond, Search: true,
	}
	c.Impersonation.Typed = &reference.ImpersonationTypedConfiguration{
		KeyedStart: &startCustody,
		KeyedRequest: &impersonationpg.KeyedRequestCustody{
			ConfigurationID: "reference-go-typed-request-v1", ActiveKey: "typed-request",
			Keys: map[string][]byte{"typed-request": bytes.Repeat([]byte{0xe1}, 32)},
		},
		KeyedApproval: &impersonationpg.KeyedApprovalCustody{
			ConfigurationID: "reference-go-typed-approval-v1", ActiveKey: "typed-approval",
			Keys: map[string][]byte{"typed-approval": bytes.Repeat([]byte{0xe2}, 32)},
		},
		PrivateAuthorization: disclosure,
	}
}

type referenceImpersonationTypedPolicy struct {
	keyed          referenceImpersonationKeyedRequestPolicy
	quorum         referenceImpersonationQuorumPolicy
	revoke         referenceImpersonationRevocationPolicy
	inventoryMu    sync.RWMutex
	inventoryActor identity.UserID
	inventoryOnce  bool
}

func (p *referenceImpersonationTypedPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	switch c.Request.Action {
	case "identity.impersonation.list":
		if err := ctx.Err(); err != nil {
			return authorization.Decision{}, err
		}
		p.inventoryMu.Lock()
		defer p.inventoryMu.Unlock()
		r := c.Request
		if p.inventoryActor != "" && c.PolicyRevision == 9 && r.Tenant == otpTenant && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == authorization.SubjectID(p.inventoryActor) && r.Resource.Type == "identity.impersonation.inventory" && r.Resource.ID == "grants" {
			if p.inventoryOnce {
				p.inventoryActor, p.inventoryOnce = "", false
			}
			return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
		}
		return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
	case "identity.impersonation.quorum":
		return p.quorum.Decide(ctx, c)
	case "identity.impersonation.revoke":
		return p.revoke.Decide(ctx, c)
	default:
		return p.keyed.Decide(ctx, c)
	}
}

type referenceImpersonationTypedDisclosure struct {
	mu        sync.RWMutex
	binding   identity.CommandBinding
	requester identity.UserID
	reviewer  identity.UserID
	allow     bool
	calls     int
}

func (p *referenceImpersonationTypedDisclosure) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	attributes := authorization.Attributes{
		"impersonation.grant-id":     authorization.StringValue(p.binding.RecordID),
		"identity.command.id":        authorization.StringValue(string(p.binding.CommandID)),
		"impersonation.requester-id": authorization.StringValue(string(p.requester)),
		"impersonation.reviewers":    authorization.StringSetValue([]string{"01:" + string(p.reviewer)}),
		"impersonation.scope":        authorization.StringSetValue([]string{"request.reason", "approval.reason"}),
	}
	r := c.Request
	if p.allow && p.binding.CommandID != "" && c.Validate() == nil && c.PolicyRevision == 9 && c.CorrelationID == p.binding.CorrelationID && r.Action == "identity.impersonation.revoke-result-private" && r.Tenant == authorization.TenantID(p.binding.TenantID) && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == authorization.SubjectID(p.binding.ActorID) && r.Resource.Type == "identity.user" && r.Resource.ID == authorization.ResourceID(p.binding.UserID) && reflect.DeepEqual(r.Attributes, attributes) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: 9}, nil
	}
	return authorization.Decision{Outcome: authorization.Deny, Revision: 9}, nil
}

func proveReferenceImpersonationTyped(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, native *reference.ImpersonationService, config reference.StoreConfiguration, policy *referenceImpersonationTypedPolicy, disclosure *referenceImpersonationTypedDisclosure, requesterCookies, reviewerCookies []*http.Cookie, requesterCSRF, reviewerCSRF string, target identity.UserID) {
	t.Helper()
	if config.Impersonation == nil || config.Impersonation.Typed == nil || config.HTTPImpersonation != nil || config.HTTPImpersonationDirect != nil || config.HTTPImpersonationRequest != nil || config.HTTPImpersonationApproval != nil || config.HTTPImpersonationDenial != nil || config.HTTPImpersonationQuorum != nil || config.HTTPImpersonationRevocation != nil {
		t.Fatal("typed Go consumer requires an explicit separate configuration without impersonation HTTP selection")
	}
	ordinary := func(cookies []*http.Cookie, csrf string) impersonationpg.Authentication {
		t.Helper()
		var bearer string
		for _, cookie := range cookies {
			if cookie == nil || !cookie.HttpOnly || !strings.HasPrefix(cookie.Name, "__Host-") || bearer != "" {
				t.Fatal("typed Go consumer requires the genuine ordinary password/TOTP cookie")
			}
			bearer = cookie.Value
		}
		if _, err := session.ParseToken(bearer); err != nil {
			t.Fatal("genuine ordinary credential unavailable")
		}
		token, err := session.ParseCSRFToken(csrf)
		if err != nil {
			t.Fatal("genuine ordinary synchronizer unavailable")
		}
		return impersonationpg.Authentication{Tenant: otpTenant, Bearer: authentication.NewBearerCredential(bearer), CSRF: token}
	}
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	requesterHuman := organizationHumanFromSession(t, ctx, sessions, requesterCookies, requesterCSRF)
	reviewerHuman := organizationHumanFromSession(t, ctx, sessions, reviewerCookies, reviewerCSRF)
	if requesterHuman.user == reviewerHuman.user || requesterHuman.user == target || reviewerHuman.user == target {
		t.Fatal("typed Go consumer needs independent actual requester, reviewer and target")
	}
	requester, reviewer := ordinary(requesterCookies, requesterCSRF), ordinary(reviewerCookies, reviewerCSRF)
	policy.keyed.selectRequester(requesterHuman.user, target)
	key, err := identity.NewIdempotencyKey([]byte("reference-go-typed-original-request"))
	if err != nil {
		t.Fatal(err)
	}
	scope, err := impersonation.NewScope([]string{"profile.read"})
	if err != nil {
		t.Fatal(err)
	}
	reason, err := impersonation.NewReason("private genuine Go-only original request")
	if err != nil {
		t.Fatal(err)
	}
	input := impersonationpg.KeyedRequestInput{Authentication: requester, Target: target, Scope: scope, Reason: reason, Duration: 10 * time.Minute, RequiredApprovals: 1, Network: "127.0.0.1", Key: key}
	pending, requested, err := native.RequestGrant(ctx, input)
	if err != nil || requested.Outcome != identity.CommitOutcomeCommitted || requested.Feature == nil || requested.Feature.BeforeVersion != 0 || requested.Feature.AfterVersion != 1 || pending.Grant.Status() != impersonation.StatusPendingApproval || pending.Grant.Version() != 1 || pending.Grant.Request().Reason() != reason || pending.Grant.Request().Actor().User() != requesterHuman.user || pending.Grant.Request().Target().User() != target {
		t.Fatal("Go-only typed request lost original private intent or exact native receipt", err)
	}
	grantID := pending.Grant.ID()
	policy.keyed.selectRecovery(requested.Binding.CommandID)
	policy.keyed.selectApproval(reviewerHuman.user, grantID)
	policy.quorum.selectGrant(reviewerHuman.user, grantID)
	approvalKey, err := identity.NewIdempotencyKey([]byte("reference-go-typed-original-approval"))
	if err != nil {
		t.Fatal(err)
	}
	approvalReason, err := impersonation.NewReason("private genuine Go-only independent approval")
	if err != nil {
		t.Fatal(err)
	}
	approvalInput := impersonationpg.KeyedApprovalInput{Authentication: reviewer, GrantID: grantID, ExpectedVersion: 1, Reason: approvalReason, Network: "127.0.0.1", Key: approvalKey}
	approved, approval, err := native.ApproveQuorum(ctx, approvalInput)
	if err != nil || approval.Outcome != identity.CommitOutcomeCommitted || approval.Feature == nil || approval.Feature.BeforeVersion != 1 || approval.Feature.AfterVersion != 2 || approved.Quorum.GrantID != grantID || approved.Quorum.Status != impersonation.StatusApproved || approved.Quorum.Version != 2 || approved.Quorum.RequiredApprovals != 1 || len(approved.Quorum.Approvals) != 1 || approved.Quorum.Approvals[0].ApproverID != reviewerHuman.user {
		t.Fatal("Go-only independent typed approval lost its exact complete quorum and receipt", err)
	}
	policy.keyed.selectApprovalRecovery(approval.Binding.CommandID)
	quorumInput := impersonationpg.QuorumInput{Tenant: otpTenant, Bearer: reviewer.Bearer, GrantID: grantID}
	current, err := native.CurrentQuorum(ctx, quorumInput)
	if err != nil || !reflect.DeepEqual(current, approved.Quorum) {
		t.Fatal("Go-only current quorum lost the exact approved version or ordered decision", err)
	}
	snapshot := func() []string {
		t.Helper()
		tables := [][2]string{{"identity_impersonation", "grants"}, {"identity_impersonation", "approvals"}, {"identity_impersonation", "revocations"}, {config.Session.Native.Execution.Repository.Schema, "sessions"}, {config.Session.Native.Execution.Repository.Schema, "families"}, {config.Session.Native.Execution.Repository.Schema, "session_issuances"}, {"identity", "users"}, {"identity", "commands"}, {"identity", "request_key_mappings"}, {"audit", "records"}, {"public", "outbox_messages"}}
		state := make([]string, len(tables))
		for i, table := range tables {
			if err := f.pool.Raw().QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text FROM `+pgx.Identifier{table[0], table[1]}.Sanitize()+` r`).Scan(&state[i]); err != nil {
				t.Fatal("observe exact Go-only typed native effects", table, err)
			}
		}
		return state
	}
	settled := snapshot()
	assertPending := func(result impersonation.RequestResult, receipt identity.CommandResult, err error) {
		t.Helper()
		if err != nil || !reflect.DeepEqual(result, pending) || !reflect.DeepEqual(receipt, requested) {
			t.Fatal("later approval replaced the original pending typed Request result or receipt", err)
		}
	}
	assertPending(native.RequestGrant(ctx, input))
	assertPending(native.RecoverRequestGrant(ctx, requester, requested.Binding))
	assertApproval := func(result impersonation.ApproveResult, receipt identity.CommandResult, err error) {
		t.Helper()
		if err != nil || !reflect.DeepEqual(result, approved) || !reflect.DeepEqual(receipt, approval) {
			t.Fatal("typed approval retry or recovery changed the original quorum or receipt", err)
		}
	}
	assertApproval(native.ApproveQuorum(ctx, approvalInput))
	assertApproval(native.RecoverApproveQuorum(ctx, reviewer, approval.Binding))
	if !reflect.DeepEqual(snapshot(), settled) {
		t.Fatal("Go-only typed request or approval replay repeated native effects")
	}
	policy.revoke.selectGrant(reviewerHuman.user, target, grantID)
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	revokeReason, err := impersonation.NewReason("private genuine Go-only revocation")
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := native.PrepareRevoke(ctx, impersonationpg.RevokeInput{Authentication: reviewer, CommandID: command, GrantID: grantID, ExpectedVersion: 2, Reason: revokeReason, Network: "127.0.0.1"})
	if err != nil {
		t.Fatal("prepare original authorized Go-only revocation", err)
	}
	binding, err := prepared.Binding()
	if err != nil {
		t.Fatal(err)
	}
	policy.revoke.selectRecovery(command)
	disclosure.mu.Lock()
	disclosure.binding, disclosure.requester, disclosure.reviewer = binding, requesterHuman.user, reviewerHuman.user
	disclosure.mu.Unlock()
	hidden, revoked, err := native.ExecuteRevoke(ctx, prepared)
	if !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(hidden, impersonation.RevokeResult{}) || revoked.Outcome != identity.CommitOutcomeCommitted || revoked.Binding != binding || revoked.Feature == nil || revoked.Feature.BeforeVersion != 2 || revoked.Feature.AfterVersion != 3 {
		t.Fatal("separate private denial obscured committed Go-only revocation or disclosed full Grant", err)
	}
	if observed, err := native.Recover(ctx, reviewer, binding); err != nil || !reflect.DeepEqual(observed, revoked) {
		t.Fatal("private result denial changed the original native receipt", err)
	}
	settled = snapshot()
	disclosure.mu.Lock()
	disclosure.allow = true
	disclosure.mu.Unlock()
	full, recovered, err := native.RecoverRevoke(ctx, reviewer, binding)
	if err != nil || !reflect.DeepEqual(recovered, revoked) || full.Grant.Status() != impersonation.StatusRevoked || full.Grant.Version() != 3 || !reflect.DeepEqual(full.Grant.Request(), pending.Grant.Request()) || !full.Grant.ExpiresAt().Equal(pending.Grant.ExpiresAt()) || len(full.Grant.Approvals()) != 1 || full.Grant.Approvals()[0].Reason() != approvalReason || full.Grant.Approvals()[0].Approver().User() != reviewerHuman.user || !full.Grant.Approvals()[0].At().Equal(approved.Quorum.Approvals[0].DecidedAt) {
		t.Fatal("authorized Reference private recovery lost original request, decision, deadline or receipt", err)
	}
	if !reflect.DeepEqual(snapshot(), settled) {
		t.Fatal("Go-only private recovery repeated effects or issued a session")
	}
	policy.inventoryMu.Lock()
	policy.inventoryActor = reviewerHuman.user
	policy.inventoryMu.Unlock()
	inventoryInput := impersonationpg.GrantInventoryInput{Tenant: otpTenant, Bearer: reviewer.Bearer, Limit: 10}
	accessAudits := func() int64 {
		t.Helper()
		var count int64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE action='identity.impersonation.list' AND outcome=$1`, int64(audit.OutcomeSucceeded)).Scan(&count); err != nil {
			t.Fatal("observe durable successful inventory access audit", err)
		}
		return count
	}
	beforeInventory := accessAudits()
	page, err := native.ListGrants(ctx, inventoryInput)
	if err != nil || len(page.Entries) != 1 || page.NextCursor != "" {
		t.Fatal("Go-only inventory did not return the exact retained revoked grant", err)
	}
	entry := page.Entries[0]
	if entry.GrantID != grantID || entry.ActorID != requesterHuman.user || entry.TargetID != target || entry.Status != impersonation.StatusRevoked || entry.Version != 3 || !entry.RequestedAt.Equal(pending.Grant.RequestedAt()) || !entry.GrantExpiresAt.Equal(pending.Grant.ExpiresAt()) || entry.Child != nil || accessAudits() != beforeInventory+1 {
		t.Fatal("inventory lost safe original metadata or returned before one durable access audit")
	}
	var accessCanonical []byte
	if err := f.pool.Raw().QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE action='identity.impersonation.list' AND outcome=$1`, int64(audit.OutcomeSucceeded)).Scan(&accessCanonical); err != nil {
		t.Fatal("read committed successful inventory access audit", err)
	}
	accessRecord, err := audit.ParseCanonicalJSON(accessCanonical, audit.DefaultLimits())
	if err != nil || accessRecord.Action() != "identity.impersonation.list" || accessRecord.Outcome() != audit.OutcomeSucceeded || accessRecord.Actor().ID() != string(reviewerHuman.user) {
		t.Fatal("inventory access audit lost the exact genuine ordinary reader", err)
	}
	safePage, err := json.Marshal(page)
	if err != nil {
		t.Fatal("encode safe inventory metadata", err)
	}
	for _, secret := range []string{reason.StorageText(), approvalReason.StorageText(), revokeReason.StorageText(), requester.Bearer.Token(), reviewer.Bearer.Token(), requesterCSRF, reviewerCSRF} {
		if bytes.Contains(safePage, []byte(secret)) || bytes.Contains(accessCanonical, []byte(secret)) {
			t.Fatal("inventory page or mandatory access audit disclosed private reasons or ordinary credentials")
		}
	}
	beforeSearch := accessAudits()
	var validSearchIndexes int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_index i
JOIN pg_catalog.pg_class c ON c.oid=i.indexrelid
JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='identity_impersonation' AND i.indisvalid
AND c.relname IN ('grant_inventory_by_actor','grant_inventory_by_target')`).Scan(&validSearchIndexes); err != nil || validSearchIndexes != 2 {
		t.Fatal("the selected Reference migration plan did not install both valid search indexes", err)
	}
	for _, selector := range []impersonationpg.GrantInventoryInput{
		{Tenant: otpTenant, Bearer: reviewer.Bearer, Limit: 1, ActorID: requesterHuman.user},
		{Tenant: otpTenant, Bearer: reviewer.Bearer, Limit: 1, TargetID: target},
	} {
		filtered, err := native.ListGrants(ctx, selector)
		if err != nil || len(filtered.Entries) != 1 || filtered.NextCursor != "" || !reflect.DeepEqual(filtered.Entries[0], entry) {
			t.Fatal("exact indexed search did not return the same safe retained grant", err)
		}
	}
	miss := inventoryInput
	miss.TargetID = reviewerHuman.user
	if filtered, err := native.ListGrants(ctx, miss); err != nil || len(filtered.Entries) != 0 || filtered.NextCursor != "" || accessAudits() != beforeSearch+3 {
		t.Fatal("exact search leaked a nonmatching grant or skipped its access audit", err)
	}
	combined := miss
	combined.ActorID = requesterHuman.user
	if filtered, err := native.ListGrants(ctx, combined); !errors.Is(err, impersonation.ErrInvalidInput) || !reflect.DeepEqual(filtered, impersonation.GrantInventoryPage{}) || accessAudits() != beforeSearch+3 {
		t.Fatal("unsupported combinations must be rejected before reading or auditing", err)
	}
	unauthorized := inventoryInput
	unauthorized.Bearer = requester.Bearer
	unauthorized.TargetID = target
	if page, err := native.ListGrants(ctx, unauthorized); !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(page, impersonation.GrantInventoryPage{}) {
		t.Fatal("ordinary requester inherited inventory permission or received partial metadata", err)
	}
	func() {
		const installFailure = `CREATE FUNCTION public.reference_inventory_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'owned inventory access audit failure'; END $$;
CREATE TRIGGER reference_inventory_audit_failure BEFORE INSERT ON audit.records FOR EACH ROW WHEN (NEW.action='identity.impersonation.list') EXECUTE FUNCTION public.reference_inventory_audit_failure()`
		if _, err := f.pool.Raw().Exec(ctx, installFailure); err != nil {
			t.Fatal("install narrow owned inventory audit failure", err)
		}
		defer func() {
			cleanup, stop := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer stop()
			if _, err := f.pool.Raw().Exec(cleanup, `DROP TRIGGER IF EXISTS reference_inventory_audit_failure ON audit.records; DROP FUNCTION IF EXISTS public.reference_inventory_audit_failure()`); err != nil {
				t.Error("remove owned inventory audit failure", err)
			}
		}()
		before := snapshot()
		filtered := inventoryInput
		filtered.ActorID = requesterHuman.user
		if page, err := native.ListGrants(ctx, filtered); err == nil || !reflect.DeepEqual(page, impersonation.GrantInventoryPage{}) {
			t.Fatal("inventory returned safe metadata without its required durable access audit", err)
		}
		if !reflect.DeepEqual(snapshot(), before) {
			t.Fatal("failed mandatory inventory audit changed grants, sessions or protected effects")
		}
	}()
	policy.inventoryMu.Lock()
	policy.inventoryOnce = true
	policy.inventoryMu.Unlock()
	beforeWithdrawal := accessAudits()
	if page, err := native.ListGrants(ctx, inventoryInput); !errors.Is(err, identity.ForbiddenError{}) || !reflect.DeepEqual(page, impersonation.GrantInventoryPage{}) {
		t.Fatal("inventory disclosed a page after its administrator lost read permission", err)
	}
	if accessAudits() != beforeWithdrawal+1 {
		t.Fatal("test did not reach the acknowledged read before final authorization")
	}
	if err := f.stores.Close(ctx); err != nil {
		t.Fatal("close the shared graph after its Go-only typed journey", err)
	}
	if result, err := native.CurrentQuorum(ctx, quorumInput); !errors.Is(err, identity.UnavailableError{}) || !reflect.DeepEqual(result, impersonation.QuorumResult{}) {
		t.Fatal("retained typed impersonation handle escaped graph shutdown", err)
	}
	if _, err := features.Impersonation(); !errors.Is(err, identity.UnavailableError{}) {
		t.Fatal("closed graph recreated a typed impersonation handle", err)
	}
}
