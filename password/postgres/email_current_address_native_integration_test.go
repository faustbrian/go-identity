//go:build integration

package passwordpostgres

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	email "github.com/faustbrian/go-identity/email"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// Every tested transition uses the real password, known-empty MFA, Kernel,
// original issuance/one-use, counters, encrypted preparation/delivery, audit and
// scalar lifecycle owners. Starting verified email is explicit fixture data;
// neither challenged proof nor any tested effect is seeded. Only the in-process
// sender is controlled; no external delivery certification is claimed.
func TestNativeEmailCurrentAddressChangeRollback(t *testing.T) {
	withNativeCurrentAddressChange(t, func(f *nativeCurrentAddressFixture) {
		ctx, s := f.ctx, f.service
		request := f.request(t)
		initial, err := s.RequestCurrentAddress(ctx, request)
		if err != nil || initial.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("old-address challenge commit", initial.Outcome, err)
		}
		f.assertCandidateAbsent(t)
		oldProof, oldGrant := f.proof(t, request.Primary.CommandID, f.previous, "identity.email.change-request", kernel.CurrentAddressChangeRequestOperation())
		defer func() {
			_ = oldProof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		}()
		if oldGrant.Payload().Resource != string(f.previous) || oldGrant.Payload().Caveats["email.profile"] != "management-current-address-v1" {
			t.Fatal("old challenge changed original recipient")
		}
		q := f.query(request.Primary.CommandID, f.previous)
		recovered, err := s.CurrentAddressRequestRecover(ctx, q, f.caller)
		if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("old challenge recovery", err)
		}
		primary := f.request(t).Primary
		confirmation := EmailCurrentAddressConfirmRequest{Primary: primary, Token: oldProof, Network: "192.0.2.11"}
		for _, mutate := range []func(*EmailCurrentAddressConfirmRequest){
			func(r *EmailCurrentAddressConfirmRequest) { r.Primary.AddressID = "wrong-candidate" },
			func(r *EmailCurrentAddressConfirmRequest) { r.Primary.TenantID = "other-tenant" },
			func(r *EmailCurrentAddressConfirmRequest) { r.Primary.Caller.Request.Subject.ID = "other-user" },
		} {
			wrong := confirmation
			wrong.Primary.Caller = confirmation.Primary.Caller.Clone()
			mutate(&wrong)
			if result, err := s.ConfirmCurrentAddress(ctx, wrong); err == nil || result.AddressID != "" {
				t.Fatal("foreign or changed candidate borrowed old proof")
			}
			f.assertCandidateAbsent(t)
		}
		// Fail child delivery after the old-proof gate/primary consumption. The
		// sole Work must roll every effect back, not spend proof in a precursor.
		if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_current_child() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.purpose='identity.email.verification-request' THEN RAISE EXCEPTION 'synthetic selected rollback'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_current_child BEFORE INSERT ON identity.delivery_intents FOR EACH ROW EXECUTE FUNCTION public.reject_current_child()`); err != nil {
			t.Fatal(err)
		}
		if result, err := s.ConfirmCurrentAddress(ctx, confirmation); err == nil || result.Outcome == identity.CommitOutcomeCommitted || result.AddressID != "" {
			t.Fatal("failed child delivery committed candidate", err)
		}
		f.assertCandidateAbsent(t)
		var uses int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT uses FROM public.capability_identity_one_use WHERE capability_id=$1`, oldGrant.Payload().ID).Scan(&uses); err != nil || uses != 0 {
			t.Fatal("rollback spent old-address proof", uses, err)
		}
		var consumed bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT consumed_command_id IS NOT NULL FROM identity_password.reauthentication_records WHERE proof_id=$1`, string(primary.Proof.Proof.ID)).Scan(&consumed); err != nil || consumed {
			t.Fatal("rollback spent fresh action proof", err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_current_child ON identity.delivery_intents; DROP FUNCTION public.reject_current_child()`); err != nil {
			t.Fatal(err)
		}
		// A terminal abort retains its original receipt and proof reservation.
		// Zero committed uses is not reusable or transferable authority.
		aborted, err := s.ChangeRequestRecover(ctx, f.query(confirmation.Primary.CommandID, f.candidate), f.caller)
		var unavailable identity.UnavailableError
		if !errors.As(err, &unavailable) || aborted.Outcome != identity.CommitOutcomeNotCommitted || aborted.AddressID != "" {
			t.Fatal("original aborted receipt recovery", aborted.Outcome, err)
		}
		confirmation.Primary.CommandID, _ = identity.NewCommandID()
		if denied, err := s.ConfirmCurrentAddress(ctx, confirmation); err == nil || denied.Outcome == identity.CommitOutcomeCommitted || denied.AddressID != "" {
			t.Fatal("aborted old proof was reassigned to a new command")
		}
		f.assertCandidateAbsent(t)
	})
}

func TestNativeEmailCurrentAddressChangeJourney(t *testing.T) {
	withNativeCurrentAddressChange(t, func(f *nativeCurrentAddressFixture) {
		ctx, s := f.ctx, f.service
		// This independent fixture reaches genuine happy acceptance even if an
		// abort/recovery assertion fails in the separate rollback selector.
		nextRequest := f.request(t)
		nextChallenge, err := s.RequestCurrentAddress(ctx, nextRequest)
		if err != nil || nextChallenge.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("fresh original old challenge", err)
		}
		f.assertCandidateAbsent(t)
		nextOldProof, nextOldGrant := f.proof(t, nextRequest.Primary.CommandID, f.previous, "identity.email.change-request", kernel.CurrentAddressChangeRequestOperation())
		defer func() {
			_ = nextOldProof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		}()
		confirmation := EmailCurrentAddressConfirmRequest{Primary: f.request(t).Primary, Token: nextOldProof, Network: "192.0.2.11"}
		pending, err := s.ConfirmCurrentAddress(ctx, confirmation)
		if err != nil || pending.Outcome != identity.CommitOutcomeCommitted || pending.AddressID != f.candidate || pending.IdentifierVersion != 1 || pending.VerificationVersion != 1 {
			t.Fatal("same-Work old possession and pending attachment", pending.Outcome, err)
		}
		var uses int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT uses FROM public.capability_identity_one_use WHERE capability_id=$1`, nextOldGrant.Payload().ID).Scan(&uses); err != nil || uses != 1 {
			t.Fatal("old proof was not consumed once", uses, err)
		}
		newProof, newGrant := f.proof(t, confirmation.Primary.CommandID, f.candidate, "identity.email.change-confirm", kernel.CurrentAddressChangeConfirmationOperation())
		defer func() {
			_ = newProof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		}()
		if newGrant.Payload().Operation != "identity.identifier.verify" || newGrant.Payload().Resource != string(f.candidate) || newGrant.Payload().Caveats["email.confirm_operation"] != "identity.email.change-confirm" {
			t.Fatal("continuation issued wrong child authority")
		}
		replayed, err := s.ChangeRequestRecover(ctx, f.query(confirmation.Primary.CommandID, f.candidate), f.caller)
		if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.AddressID != f.candidate || replayed.IdentifierVersion != 1 {
			t.Fatal("proof-free exact continuation recovery", err)
		}
		another := confirmation
		another.Primary.CommandID, _ = identity.NewCommandID()
		if result, err := s.ConfirmCurrentAddress(ctx, another); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("spent old/fresh proofs attached twice")
		}
		callback, _ := url.Parse(f.callback)
		caller := f.caller.Clone()
		caller.Request.Action = "identity.email.change-confirm"
		id, _ := identity.NewCommandID()
		caller.CorrelationID = string(id)
		complete := email.ChangeConfirmRequest{TenantID: f.tenant, CommandID: id, Token: newProof, Callback: *callback, Caller: caller, Network: "192.0.2.11"}
		confirmed, err := s.ChangeConfirm(ctx, complete)
		projection, projectionErr := confirmed.Address.Bindings()
		if err != nil || projectionErr != nil || confirmed.Outcome != identity.CommitOutcomeCommitted || !projection.Primary || !projection.Verified {
			t.Fatal("existing new-address verification/promotion", confirmed.Outcome, err)
		}
		confirmed, err = s.ChangeConfirm(ctx, complete)
		if err != nil || confirmed.Outcome != identity.CommitOutcomeCommitted || !confirmed.Replayed {
			t.Fatal("original new-address completion replay", err)
		}
		var notices, primaryCount int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND purpose='identity.email.change-notification'),(SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND is_primary AND verified AND identifier_id=$3)`, string(f.tenant), string(f.user), string(f.candidate)).Scan(&notices, &primaryCount); err != nil || notices != 1 || primaryCount != 1 {
			t.Fatal("final primary/old-address notice not atomic exactly once", notices, primaryCount, err)
		}
	})
}

func (f *nativeCurrentAddressFixture) query(command identity.CommandID, record identity.IdentifierID) identity.RecoveryQuery {
	return identity.RecoveryQuery{CommandID: command, TenantID: f.tenant, UserID: f.user, ActorID: identity.ActorID(f.user), ActorKind: authorization.SubjectUser, OperationID: "identity.email.change-request", RecordID: string(record)}
}

func (f *nativeCurrentAddressFixture) assertCandidateAbsent(t *testing.T) {
	t.Helper()
	var count int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3`, string(f.tenant), string(f.user), string(f.candidate)).Scan(&count); err != nil || count != 0 {
		t.Fatal("old challenge/denial attached candidate", count, err)
	}
}

// Only the actual delivery worker presents the original bearer to its sender.
// Restored issuer checkpoints intentionally cannot expose/transfer a token.
func (f *nativeCurrentAddressFixture) proof(t *testing.T, command identity.CommandID, record identity.IdentifierID, action string, op identity.FeatureOperation) (capability.Proof, capability.Grant) {
	t.Helper()
	config := f.service.config()
	authz, err := authorization.NewDecisionService(signupVerificationWorkerPolicy{3})
	if err != nil {
		t.Fatal(err)
	}
	policy := delivery.DefaultConfig()
	policy.Production, policy.DedupeTTL = true, 25*time.Hour
	owner, err := deliverypg.NewEnqueueService(f.ctx, f.pool, deliverypg.EnqueueConfig{Custody: nativeCurrentAddressDeliveryCustody(config.ActiveEnvelopeKeyID), Coordinator: f.proofOwner.c.Coordinator, PolicyID: config.PolicyID, PolicyVersion: 3, AuditRetentionVersion: 1, Timeout: 3 * time.Second, NamespaceKey: [32]byte{0xcb}, Policies: map[uint64]delivery.Config{1: policy}, StateTracking: true}, f.service.crypto, authz, nativeCurrentAddressTemplates())
	if err != nil {
		t.Fatal("actual current-address delivery owner", err)
	}
	purpose := capability.Purpose("identity.email.change-request")
	endpointPath := "/old"
	address := "current-old@example.test"
	if op == kernel.CurrentAddressChangeConfirmationOperation() {
		purpose = "identity.identifier.verify"
		endpointPath = "/new"
		address = "current-new@example.test"
	}
	var token string
	calls := 0
	worker, err := owner.NewWorker(deliverypg.WorkerConfig{Scope: authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "current-address-worker", Request: authorization.Request{Tenant: authorization.TenantID(f.tenant), Action: "identity.delivery.process", Subject: authorization.Subject{ID: "current-address-worker", Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.delivery-worker", ID: "current-address-worker"}}}, ProviderConfigVersion: 1}, signupVerificationSender(func(_ context.Context, a delivery.Attempt) (delivery.DeliveryResult, error) {
		if a.Recipient != address {
			t.Error("delivery changed original mailbox")
			return delivery.DeliveryResult{}, identity.ForbiddenError{}
		}
		link, err := url.Parse(a.Body)
		if err != nil {
			return delivery.DeliveryResult{}, err
		}
		if link.Scheme != "https" || link.Host != "current.example.test" || link.Path != endpointPath {
			return delivery.DeliveryResult{}, identity.ForbiddenError{}
		}
		token = link.Query().Get("token")
		calls++
		return delivery.DeliveryResult{State: delivery.StateDelivered, ObservedAt: time.Now().UTC()}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	processed, err := worker.ProcessOne(f.ctx)
	if err != nil || !processed.Claimed || processed.Completion.State != delivery.StateDelivered || calls != 1 {
		t.Fatal("genuine original link delivery", action, err)
	}
	proof, err := capability.ParseProof(token, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	grant, origin, _, err := f.service.issuer.ReadIssuanceOrigin(f.ctx, f.pool, proof, purpose)
	if err != nil || origin != command || grant.Payload().Resource != string(record) {
		t.Fatal("genuine original committed grant", err)
	}
	return proof, grant
}

func nativeCurrentCommandBytes(t *testing.T, id identity.CommandID) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.Strict().DecodeString(string(id))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
