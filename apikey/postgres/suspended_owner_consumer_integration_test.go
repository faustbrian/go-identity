//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	auditpg "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/session"
	lifecyclepg "github.com/faustbrian/go-transactional-outbox/postgres/identity"
)

func suspensionEffectCounts(t *testing.T, f nativeConsumerFixture) (audits, lifecycles int) {
	t.Helper()
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM audit.records WHERE action LIKE 'identity.api_key.%'),(SELECT count(*) FROM public.outbox_messages WHERE topic LIKE 'api_key.%')`).Scan(&audits, &lifecycles); err != nil {
		t.Fatal(err)
	}
	return audits, lifecycles
}

func setOwnerStatus(t *testing.T, f nativeConsumerFixture, user identity.UserID, from, to string) {
	t.Helper()
	// Status only: no version or authority epoch change, so any session
	// effect below comes from the suspension itself.
	tag, err := f.pool.Raw().Exec(f.ctx, `UPDATE identity.users SET status=$4 WHERE tenant_id=$1 AND user_id=$2 AND status=$3`, baselineTenant, string(user), from, to)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("owner status change", from, to, err)
	}
}

// Suspension rejects the owner's existing session and refuses a fresh
// sign-in, so the owner can neither use nor manage its keys, and the denied
// management writes no lifecycle or audit rows. After unsuspension a fresh
// session manages the still-valid key again, while a key revoked before the
// suspension stays revoked.
func TestNativeSuspendedOwnerKeysCannotBeUsedOrManaged(t *testing.T) {
	f := setupNativeConsumer(t)
	caller, user, address, candidate := f.registerCredentials()
	service, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	live := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	kept, keptUse := issueRevisionKeyAs(t, f, service, caller, "suspension-kept", live)
	revoked, revokedUse := issueRevisionKeyAs(t, f, service, caller, "suspension-revoked", live)
	// The unlimited profile takes no debit amount.
	keptUse.DebitAmount, revokedUse.DebitAmount = 0, 0
	key := func(label string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte("suspended-owner-" + label))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if out, err := service.Revoke(f.ctx, apikey.Revocation{Authentication: caller, IdempotencyKey: key("pre-revoke"), KeyID: revoked.ID, ExpectedVersion: revoked.Version, Network: "192.0.2.31"}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("owner revocation before suspension", err)
	}
	keptUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, keptUse); err != nil || out.Result == nil {
		t.Fatal("active owner's key did not verify before suspension", err)
	}
	setOwnerStatus(t, f, user, "active", "suspended")
	token, err := session.ParseToken(caller.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	if observed, err := f.config.Sessions.Get(f.ctx, session.GetRequest{TenantID: baselineTenant, Credential: credential}); err == nil && observed.Authenticated {
		t.Fatal("suspension kept the owner's existing session valid")
	}
	if fresh, _, err := f.signIn(address, candidate); err == nil || fresh.Bearer.Token() != "" {
		t.Fatal("suspended owner signed in again")
	}
	audits, lifecycles := suspensionEffectCounts(t, f)
	if out, err := service.Rotate(f.ctx, apikey.Rotation{Authentication: caller, IdempotencyKey: key("rotate"), KeyID: kept.ID, ExpectedVersion: kept.Version, Network: "192.0.2.31"}); err == nil || func() bool { _, ok := out.Record(); return ok }() {
		t.Fatal("suspended owner rotated a key")
	}
	if out, err := service.Update(f.ctx, apikey.UpdateRequest{Authentication: caller, IdempotencyKey: key("update"), KeyID: kept.ID, ExpectedVersion: kept.Version, Name: "suspended rename", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"}); err == nil || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("suspended owner updated a key")
	}
	if out, err := service.Revoke(f.ctx, apikey.Revocation{Authentication: caller, IdempotencyKey: key("self-revoke"), KeyID: kept.ID, ExpectedVersion: kept.Version, Network: "192.0.2.31"}); err == nil || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("suspended owner revoked its own key")
	}
	if a, l := suspensionEffectCounts(t, f); a != audits || l != lifecycles {
		t.Fatalf("denied management wrote effects: audits %d->%d lifecycles %d->%d", audits, a, lifecycles, l)
	}
	keptUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, keptUse); !errors.Is(err, apikey.ErrDenied) || out.Result != nil {
		t.Fatal("suspended owner's key verified", err)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, kept.ID, apikey.KeyActive, kept.Version, kept.AuthorityVersion)
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, revoked.ID, apikey.KeyRevoked, revoked.Version+1, revoked.AuthorityVersion+1)
	setOwnerStatus(t, f, user, "suspended", "active")
	fresh, freshUser, err := f.signIn(address, candidate)
	if err != nil || freshUser != user {
		t.Fatal("unsuspended owner could not sign in", err)
	}
	keptUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, keptUse); err != nil || out.Result == nil {
		t.Fatal("unsuspension did not restore the still-valid key", err)
	}
	updated, err := service.Update(f.ctx, apikey.UpdateRequest{Authentication: fresh, IdempotencyKey: key("restored-update"), KeyID: kept.ID, ExpectedVersion: kept.Version, Name: "restored rename", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"})
	if err != nil || updated.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("fresh session could not update the restored key", err)
	}
	if out, err := service.Rotate(f.ctx, apikey.Rotation{Authentication: fresh, IdempotencyKey: key("restored-rotate"), KeyID: kept.ID, ExpectedVersion: kept.Version + 1, Network: "192.0.2.31"}); err != nil || func() bool { _, ok := out.Record(); return !ok }() {
		t.Fatal("fresh session could not rotate the restored key", err)
	}
	revokedUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, revokedUse); err == nil || out.Result != nil {
		t.Fatal("unsuspension resurrected a revoked key")
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, revoked.ID, apikey.KeyRevoked, revoked.Version+1, revoked.AuthorityVersion+1)
}

// statusAdminPolicy admits only the native status actions of one fixed
// administrator on one target user, and defers everything else.
type statusAdminPolicy struct {
	base   authorization.Service
	target identity.UserID
}

func (p statusAdminPolicy) Decide(ctx context.Context, dc authorization.DecisionContext) (authorization.Decision, error) {
	r := dc.Request
	if (r.Action == "identity.user.suspend" || r.Action == "identity.user.restore") && r.Subject.Kind == authorization.SubjectUser && r.Subject.ID == "status-admin" && r.Resource.Type == "identity.user" && string(r.Resource.ID) == string(p.target) {
		return authorization.Decision{Outcome: authorization.Allow, Revision: dc.PolicyRevision}, ctx.Err()
	}
	return p.base.Decide(ctx, dc)
}

// nativeStatusService composes the genuine identity status owner on the
// fixture's primary, as an administrator's suspend/restore would run it.
func nativeStatusService(t *testing.T, f nativeConsumerFixture, target identity.UserID) *identity.UserStatusService {
	t.Helper()
	directory, err := kernel.NewRepository(f.pool, kernel.Config{MaximumDuration: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	audits, err := auditpg.NewIdentityContributor(auditpg.Config{})
	if err != nil {
		t.Fatal(err)
	}
	outbox, err := lifecyclepg.NewContributor()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{directory, audits, outbox})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(f.pool, registry, f.config.Coordinator)
	if err != nil {
		t.Fatal(err)
	}
	contracts := map[string]kernel.StatusConsumerContract{}
	for _, id := range (identity.UserStatusCommand{Binding: identity.CommandBinding{OperationID: "identity.user.suspend"}}).RequiredConsumers() {
		contracts[id] = kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{1}}
	}
	policy := identity.StatusPolicy{MaximumSuspension: time.Hour, BanRequiresReason: true, AllowedTransitions: []identity.StatusTransition{{From: identity.StatusActive, To: identity.StatusSuspended}, {From: identity.StatusSuspended, To: identity.StatusActive}}}
	owner, err := kernel.NewStatusUnitOfWork(coordinator, directory, kernel.StatusUnitOfWorkConfig{RetentionPolicyVersion: 1, PolicyVersion: 9, Policy: policy, Reasons: []string{"security"}, MaximumCascadeDuration: time.Hour, ConsumerContracts: contracts})
	if err != nil {
		t.Fatal(err)
	}
	service, err := identity.NewUserStatusService(directory, owner, statusAdminPolicy{base: f.config.Authorization, target: target}, func(_ context.Context, input identity.RedactionPolicyInput) (identity.RedactionPolicyDecision, error) {
		return identity.RedactionPolicyDecision{VisibleFields: input.Fields, PolicyID: "status-policy", PolicyVersion: 9, Reason: "visible"}, nil
	}, identity.UserStatusConfig{Query: identity.UserQueryConfig{Clock: clock.System{}, MaximumDuration: 2 * time.Second, PolicyID: "status-policy", PolicyVersion: 9, RedactionReasons: []identity.PolicyReason{"visible"}, ValidateCanonicalUserID: func(context.Context, identity.UserID) error { return nil }}, Policy: policy, PolicyVersion: 9, Reasons: []string{"security"}})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func nativeStatusChange(t *testing.T, f nativeConsumerFixture, status *identity.UserStatusService, user identity.UserID, operation string) {
	t.Helper()
	var version, authority uint64
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT version::text::bigint,authority_version::text::bigint FROM identity.users WHERE tenant_id=$1 AND user_id=$2`, baselineTenant, string(user)).Scan(&version, &authority); err != nil {
		t.Fatal(err)
	}
	id := commandID(t)
	reason := "security"
	call := status.UserSuspend
	if operation == "identity.user.restore" {
		reason, call = "", status.UserRestore
	}
	request := identity.UserStatusRequest{CommandID: id, TenantID: baselineTenant, UserID: user, ExpectedVersion: version, ExpectedAuthorityVersion: authority, Reason: reason, CorrelationID: string(id), ActorScope: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: "status-admin"}, Action: authorization.Action(operation), Tenant: baselineTenant, Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}}
	if out, err := call(f.ctx, request); err != nil || out.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatalf("native %s: %v", operation, err)
	}
}

// The product's real suspension path is the native status owner, which also
// advances the user's epochs. The old session stays rejected even after
// restore; a fresh session manages the still-valid key, which verifies again,
// while the key revoked before the suspension stays revoked.
func TestNativeStatusOwnerSuspensionAndRestoreOfKeyOwner(t *testing.T) {
	f := setupNativeConsumer(t)
	caller, user, address, candidate := f.registerCredentials()
	status := nativeStatusService(t, f, user)
	service, err := apikeypg.NewService(f.pool, f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	live := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
	kept, keptUse := issueRevisionKeyAs(t, f, service, caller, "native-status-kept", live)
	revoked, revokedUse := issueRevisionKeyAs(t, f, service, caller, "native-status-revoked", live)
	keptUse.DebitAmount, revokedUse.DebitAmount = 0, 0
	key := func(label string) identity.IdempotencyKey {
		k, err := identity.NewIdempotencyKey([]byte("native-status-" + label))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if out, err := service.Revoke(f.ctx, apikey.Revocation{Authentication: caller, IdempotencyKey: key("pre-revoke"), KeyID: revoked.ID, ExpectedVersion: revoked.Version, Network: "192.0.2.31"}); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("owner revocation before suspension", err)
	}
	nativeStatusChange(t, f, status, user, "identity.user.suspend")
	if fresh, _, err := f.signIn(address, candidate); err == nil || fresh.Bearer.Token() != "" {
		t.Fatal("natively suspended owner signed in again")
	}
	keptUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, keptUse); !errors.Is(err, apikey.ErrDenied) || out.Result != nil {
		t.Fatal("natively suspended owner's key verified", err)
	}
	nativeStatusChange(t, f, status, user, "identity.user.restore")
	token, err := session.ParseToken(caller.Bearer.Token())
	if err != nil {
		t.Fatal(err)
	}
	credential, err := session.NewCredential(session.CredentialBearer, token)
	if err != nil {
		t.Fatal(err)
	}
	if observed, err := f.config.Sessions.Get(f.ctx, session.GetRequest{TenantID: baselineTenant, Credential: credential}); err == nil && observed.Authenticated {
		t.Fatal("native restore revived the pre-suspension session")
	}
	if out, err := service.Update(f.ctx, apikey.UpdateRequest{Authentication: caller, IdempotencyKey: key("old-session-update"), KeyID: kept.ID, ExpectedVersion: kept.Version, Name: "old session", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"}); err == nil || out.Receipt.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("pre-suspension session managed a key after restore")
	}
	fresh, freshUser, err := f.signIn(address, candidate)
	if err != nil || freshUser != user {
		t.Fatal("restored owner could not sign in", err)
	}
	keptUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, keptUse); err != nil || out.Result == nil {
		t.Fatal("native restore did not restore the still-valid key", err)
	}
	if out, err := service.Update(f.ctx, apikey.UpdateRequest{Authentication: fresh, IdempotencyKey: key("fresh-update"), KeyID: kept.ID, ExpectedVersion: kept.Version, Name: "restored rename", Permissions: []string{"invoice.read"}, Network: "192.0.2.31"}); err != nil || out.Receipt.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("fresh session could not manage the restored key", err)
	}
	revokedUse.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := service.VerifyAndConsume(f.ctx, revokedUse); err == nil || out.Result != nil {
		t.Fatal("native restore resurrected a revoked key")
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, revoked.ID, apikey.KeyRevoked, revoked.Version+1, revoked.AuthorityVersion+1)
}
