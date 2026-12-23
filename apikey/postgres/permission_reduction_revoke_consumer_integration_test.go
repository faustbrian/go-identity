//go:build integration

package postgres_test

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/apikey"
	apikeypg "github.com/faustbrian/go-identity/apikey/postgres"
)

func reductionTopicCount(t *testing.T, f nativeConsumerFixture, command identity.CommandID, topic string) int {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(string(command))
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND b.command_id=$2 AND m.topic=$3`, string(baselineTenant), raw, topic).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Under PermissionReductionRevoke a strict current-policy reduction revokes the
// key: deny-all grant, revoked status, both versions advanced once, the
// api_key.revoked.v1 lifecycle and the delete audit, replayable by the
// original command.
func TestNativePermissionReductionRevokeDisposition(t *testing.T) {
	f, c, store, decision, _ := setupReductionConsumerWith(t, nil, apikey.PermissionReductionRevoke)
	if decision.Disposition != apikey.PermissionReductionRevoke || len(decision.Grant) != 0 {
		t.Fatal("Revoke configuration did not decide a deny-all revocation")
	}
	narrowed := decision
	narrowed.CommandID = commandID(t)
	narrowed.Disposition, narrowed.Grant = apikey.PermissionReductionNarrow, slices.Clone(decision.EffectiveCurrentGrant)
	if out, err := store.ApplyPermissionReduction(f.ctx, narrowed); err == nil || out.Record != nil {
		t.Fatal("Revoke store accepted a Narrow decision")
	}
	committed, err := store.ApplyPermissionReduction(f.ctx, decision)
	if err != nil || committed.Outcome != identity.CommitOutcomeCommitted || committed.Validate(c.Configuration) != nil || committed.Record == nil || committed.Record.Status != apikey.KeyRevoked || len(committed.Record.Grant) != 0 {
		t.Fatalf("Revoke reduction did not commit a revoked successor: error_type=%T", err)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, decision.KeyID, apikey.KeyRevoked, decision.ExpectedKeyVersion+1, decision.ExpectedAuthorityVersion+1)
	if revoked, changed := reductionTopicCount(t, f, decision.CommandID, "api_key.revoked.v1"), reductionTopicCount(t, f, decision.CommandID, "api_key.permissions_changed.v1"); revoked != 1 || changed != 0 {
		t.Fatalf("Revoke lifecycle revoked=%d permissions_changed=%d, want 1 and 0", revoked, changed)
	}
	assertAttemptAudit(t, f.ctx, f.pool, decision.CommandID, "identity.api_key.delete", audit.OutcomeSucceeded)
	retry, err := store.ApplyPermissionReduction(f.ctx, decision)
	if err != nil || retry.Record == nil || retry.Record.Status != apikey.KeyRevoked || retry.Record.Version != committed.Record.Version || retry.ConfigurationAuthority == nil || *retry.ConfigurationAuthority != *committed.ConfigurationAuthority {
		t.Fatal("exact original retry changed the committed revocation", err)
	}
	assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, decision.KeyID, apikey.KeyRevoked, decision.ExpectedKeyVersion+1, decision.ExpectedAuthorityVersion+1)
}

// Verify-time reduction records exactly the configured disposition's pair in
// the original Work: Revoke revokes the key with api_key.revoked.v1 and the
// delete audit and never emits permissions_changed; Narrow narrows it with
// permissions_changed and its update audit and never emits revoked.
func TestNativeVerificationReductionFollowsConfiguredDisposition(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		disposition           apikey.PermissionReductionDisposition
		status                apikey.KeyStatus
		event, other, action  string
		authenticatesRetained bool
		authentication        audit.Outcome
	}{
		{"revoke", apikey.PermissionReductionRevoke, apikey.KeyRevoked, "api_key.revoked.v1", "api_key.permissions_changed.v1", "identity.api_key.delete", false, audit.OutcomeDenied},
		{"narrow", apikey.PermissionReductionNarrow, apikey.KeyActive, "api_key.permissions_changed.v1", "api_key.revoked.v1", "identity.api_key.update", true, audit.OutcomeSucceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setupNativeConsumer(t)
			spec := f.config.Configuration.Spec()
			spec.PermissionReduction = tc.disposition
			selected, err := apikey.NewConfiguration(spec)
			if err != nil {
				t.Fatal(err)
			}
			f.config.Configuration = selected
			service, err := apikeypg.NewService(f.pool, f.config)
			if err != nil {
				t.Fatal("native service rejected the configured disposition", err)
			}
			issued, request := revokeDispositionKey(t, f, service)
			f.deniedGrant.Store(true)
			t.Cleanup(func() { f.deniedGrant.Store(false) })
			request.RequiredPermissions = []string{"invoice.read"}
			out, err := service.VerifyAndConsume(f.ctx, request)
			if tc.authenticatesRetained != (err == nil && out.Result != nil) || out.Validate() != nil || out.Outcome != identity.CommitOutcomeCommitted {
				t.Fatalf("verify-time %s reduction: error_type=%T principal=%t outcome=%d", tc.name, err, out.Result != nil, out.Outcome)
			}
			assertStoredKeyState(t, f.ctx, f.pool, baselineTenant, issued.ID, tc.status, issued.Version+1, issued.AuthorityVersion+1)
			if got, other := reductionTopicCount(t, f, out.Original.CommandID, tc.event), reductionTopicCount(t, f, out.Original.CommandID, tc.other); got != 1 || other != 0 {
				t.Fatalf("%s reduction lifecycle %s=%d %s=%d, want 1 and 0", tc.name, tc.event, got, tc.other, other)
			}
			assertAttemptAudit(t, f.ctx, f.pool, out.Original.CommandID, tc.action, audit.OutcomeSucceeded)
			assertAttemptAudit(t, f.ctx, f.pool, out.Original.CommandID, "identity.api_key.authenticate", tc.authentication)
			next := request
			next.AttemptID = apikey.VerificationAttemptID(commandID(t))
			if again, err := service.VerifyAndConsume(f.ctx, next); tc.authenticatesRetained != (err == nil && again.Result != nil) {
				t.Fatalf("%s key after reduction: error_type=%T principal=%t", tc.name, err, again.Result != nil)
			}
		})
	}
}

func revokeDispositionKey(t *testing.T, f nativeConsumerFixture, s *apikeypg.Service) (apikey.Record, apikey.AtomicVerificationRequest) {
	t.Helper()
	if err := s.InitializeConfiguration(f.ctx, baselineTenant); err != nil {
		t.Fatal(err)
	}
	key, _ := identity.NewIdempotencyKey([]byte("revoke-disposition-create"))
	issued, err := s.Create(f.ctx, apikey.CreateRequest{Authentication: f.caller, IdempotencyKey: key, Name: "revoke-disposition", Permissions: []string{"invoice.read", "invoice.write"}, ExpiresAt: time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond), Network: "192.0.2.1"})
	if err != nil {
		t.Fatal("actual Revoke-profile issuance", err)
	}
	record, ok := issued.Record()
	if !ok {
		t.Fatal("issued key metadata absent")
	}
	wire, err := issued.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := apikey.ParseSecret(wire)
	if err != nil {
		t.Fatal(err)
	}
	return record, apikey.AtomicVerificationRequest{AttemptID: apikey.VerificationAttemptID(commandID(t)), TenantID: baselineTenant, ConfigurationID: record.ConfigurationID, ConfigurationRevision: record.ConfigurationRevision, Candidate: record.ID, Secret: secret}
}

// The organization store revokes an organization-owned key under Revoke with
// the same lifecycle, audit and post-apply fence as the user store.
func TestNativeOrganizationPermissionReductionRevokeDisposition(t *testing.T) {
	f := setupOrganizationCacheWith(t, 3, apikey.PermissionReductionRevoke)
	verified, err := f.primary.VerifyAndConsume(f.native.ctx, f.request)
	if err != nil || verified.Result == nil {
		t.Fatal("real organization key required before native maintenance", err)
	}
	binding, err := apikey.NewOrganizationSourceAuthorityBinding(*verified.Result, f.configuration.Configuration, verified.Result.VerifiedAt)
	if err != nil {
		t.Fatal(err)
	}
	f.native.deniedGrant.Store(true)
	t.Cleanup(func() { f.native.deniedGrant.Store(false) })
	observed, err := f.primary.ObserveOrganizationSourceAuthority(f.native.ctx, binding)
	if err != nil {
		t.Fatal("actual current organization policy unavailable", err)
	}
	current := apikey.CurrentAuthority{Owner: observed.Owner, OwnerActive: true, TenantActive: true, Permissions: slices.Clone(observed.Grant), PolicyVersion: observed.PolicyVersion, ConfigurationAuthority: observed.ConfigurationAuthority, ReadStartedAt: observed.ReadStartedAt, VerifiedAt: observed.VerifiedAt, ValidUntil: observed.ValidUntil}
	decision, err := (apikey.ScopePolicy{}).DecidePermissionReduction(commandID(t), observed.Record, current, f.configuration.Configuration, observed.VerifiedAt)
	if err != nil || decision.Disposition != apikey.PermissionReductionRevoke {
		t.Fatal("organization Revoke configuration did not decide a revocation", err)
	}
	committed, err := f.store.ApplyPermissionReduction(f.native.ctx, decision)
	if err != nil || committed.Outcome != identity.CommitOutcomeCommitted || committed.Validate(f.configuration.Configuration) != nil || committed.Record == nil || committed.Record.Status != apikey.KeyRevoked {
		t.Fatalf("organization Revoke reduction did not commit: error_type=%T", err)
	}
	assertStoredKeyState(t, f.native.ctx, f.native.pool, baselineTenant, decision.KeyID, apikey.KeyRevoked, decision.ExpectedKeyVersion+1, decision.ExpectedAuthorityVersion+1)
	if revoked, changed := reductionTopicCount(t, f.native, decision.CommandID, "api_key.revoked.v1"), reductionTopicCount(t, f.native, decision.CommandID, "api_key.permissions_changed.v1"); revoked != 1 || changed != 0 {
		t.Fatalf("organization Revoke lifecycle revoked=%d permissions_changed=%d, want 1 and 0", revoked, changed)
	}
	assertAttemptAudit(t, f.native.ctx, f.native.pool, decision.CommandID, "identity.api_key.delete", audit.OutcomeSucceeded)
	retry, err := f.store.ApplyPermissionReduction(f.native.ctx, decision)
	if err != nil || retry.Record == nil || retry.Record.Version != committed.Record.Version {
		t.Fatal("exact organization retry changed the committed revocation", err)
	}
	request := f.request
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	if out, err := f.primary.VerifyAndConsume(f.native.ctx, request); err == nil || out.Result != nil {
		t.Fatal("revoked organization key still verified")
	}
}

func keyTopicCount(t *testing.T, f nativeConsumerFixture, key apikey.KeyID, topic string) int {
	t.Helper()
	var n int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM public.identity_outbox_bindings b JOIN public.outbox_messages m ON m.id=b.effect_id WHERE b.tenant_id=$1 AND m.topic=$2 AND convert_from(m.payload,'UTF8')::jsonb->>'subject_id'=$3`, string(baselineTenant), topic, string(key)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A store Revoke held in its preparation policy callback loses to a
// verify-time Revoke of the same key that commits meanwhile: the store's
// Work fences fail, nothing is written twice and the key is revoked once.
func TestNativeRevokeStoreRacesVerifyTimeRevoke(t *testing.T) {
	gate := &reductionPreparationGate{entered: make(chan struct{}), release: make(chan struct{})}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate.release) }) }
	defer release()
	x := setupReductionFixture(t, gate, apikey.PermissionReductionRevoke)
	ctx, cancel := context.WithTimeout(x.f.ctx, 12*time.Second)
	defer cancel()
	type answer struct {
		out apikey.PermissionReductionResult
		err error
	}
	finished := make(chan answer, 1)
	gate.armed.Store(true)
	go func() { out, err := x.store.ApplyPermissionReduction(ctx, x.decision); finished <- answer{out, err} }()
	select {
	case <-gate.entered:
	case early := <-finished:
		t.Fatal("store Revoke never reached its preparation policy callback", early.err)
	case <-ctx.Done():
		t.Fatal("store Revoke preparation was not reached")
	}
	request := x.request
	request.AttemptID = apikey.VerificationAttemptID(commandID(t))
	verified, err := x.primary.VerifyAndConsume(ctx, request)
	if !errors.Is(err, apikey.ErrDenied) || verified.Result != nil || verified.Outcome != identity.CommitOutcomeCommitted {
		t.Fatalf("verify-time Revoke did not commit during the held store Revoke: error_type=%T outcome=%d", err, verified.Outcome)
	}
	assertStoredKeyState(t, ctx, x.f.pool, baselineTenant, x.decision.KeyID, apikey.KeyRevoked, x.decision.ExpectedKeyVersion+1, x.decision.ExpectedAuthorityVersion+1)
	release()
	var lost answer
	select {
	case lost = <-finished:
	case <-ctx.Done():
		t.Fatal("released store Revoke did not finish")
	}
	// The loser's preparation sees the moved key version and fails before any
	// Work; the coordinator redacts preparation failures to UnavailableError
	// with a not-committed outcome. That is the DEVELOP-8905 gap: a definite
	// conflict reported as an outage, where the catalog expects Conflict. This
	// pins the current class until that gap is fixed (deferred-findings.md).
	if !errors.As(lost.err, &identity.UnavailableError{}) || lost.out.Outcome != identity.CommitOutcomeNotCommitted || lost.out.Record != nil {
		t.Fatalf("store Revoke did not lose as not committed: error_type=%T outcome=%d", lost.err, lost.out.Outcome)
	}
	assertStoredKeyState(t, ctx, x.f.pool, baselineTenant, x.decision.KeyID, apikey.KeyRevoked, x.decision.ExpectedKeyVersion+1, x.decision.ExpectedAuthorityVersion+1)
	if revoked, changed := keyTopicCount(t, x.f, x.decision.KeyID, "api_key.revoked.v1"), keyTopicCount(t, x.f, x.decision.KeyID, "api_key.permissions_changed.v1"); revoked != 1 || changed != 0 {
		t.Fatalf("raced revocation lifecycle revoked=%d permissions_changed=%d, want 1 and 0", revoked, changed)
	}
}
