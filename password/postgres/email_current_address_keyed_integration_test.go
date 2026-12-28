//go:build integration

package passwordpostgres

import (
	"context"
	"errors"
	"sync"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// A keyed stage whose mapping committed but whose original call never reached
// the journal (a lost acknowledgement) runs once on a matching retry; later
// retries observe that one command. The seam abandons the call after the
// mapping is won and before execution, the only place such a loss leaves a
// mapping without a journal command.
func TestNativeKeyedCurrentAddressLostAcknowledgementRunsOnce(t *testing.T) {
	withNativeCurrentAddressChange(t, func(f *nativeCurrentAddressFixture) {
		ctx, keyed := f.ctx, f.keyed(t)
		lost := f.loseNext(keyed)
		request := f.keyedRequest(t)
		key, _ := identity.NewIdempotencyKey([]byte("current-address-lost-request"))
		lost(false)
		if out, err := keyed.CurrentAddressRequest(ctx, request, key); err == nil || out.CandidateID != "" {
			t.Fatal("abandoned request reported a candidate", err)
		}
		f.assertDeliveries(t, 0, 0)
		f.assertProofConsumed(t, request, false)
		// User B presents A's key, proof and bearer. The actor is in the key
		// scope, so B gets a fresh mapping evaluated under B's own caller,
		// which holds no proof of its own and is refused. A's original stays
		// unexecuted and is not observed or consumed by B.
		foreign := request
		foreign.Primary.Caller = request.Primary.Caller.Clone()
		foreign.Primary.Caller.Request.Subject.ID = "foreign-current-address-user"
		foreign.Primary.Caller.Request.Resource.ID = "foreign-current-address-user"
		if out, err := keyed.CurrentAddressRequest(ctx, foreign, key); err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.CandidateID != "" {
			t.Fatal("another user ran or observed the lost original", out.Outcome, err)
		}
		f.assertDeliveries(t, 0, 0)
		f.assertProofConsumed(t, request, false)
		f.assertMappings(t, string(f.user), 1)
		f.assertMappings(t, "foreign-current-address-user", 0)
		first, err := keyed.CurrentAddressRequest(ctx, request, key)
		if err != nil || first.Outcome != identity.CommitOutcomeCommitted || first.CandidateID == "" {
			t.Fatal("matching retry did not run the lost original", first.Outcome, err)
		}
		f.assertDeliveries(t, 1, 0)
		f.assertProofConsumed(t, request, true)
		again, err := keyed.CurrentAddressRequest(ctx, request, key)
		if err != nil || again.Outcome != identity.CommitOutcomeCommitted || again.CommandID != first.CommandID || again.CandidateID != first.CandidateID {
			t.Fatal("second retry did not observe the one command", again.Outcome, err)
		}
		f.assertDeliveries(t, 1, 0)

		oldProof, _ := f.proof(t, first.CommandID, f.previous, "identity.email.change-request", kernel.CurrentAddressChangeRequestOperation())
		defer func() {
			_ = oldProof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		}()
		confirm := EmailCurrentAddressConfirmRequest{Primary: f.keyedRequest(t).Primary, Token: oldProof, Network: "192.0.2.11"}
		confirm.Primary.AddressID = first.CandidateID
		confirmKey, _ := identity.NewIdempotencyKey([]byte("current-address-lost-confirm"))
		lost(true)
		if out, err := keyed.CurrentAddressConfirm(ctx, confirm, confirmKey); err == nil || out.AddressID != "" {
			t.Fatal("abandoned continuation reported an address", err)
		}
		f.assertAttached(t, first.CandidateID, 0)
		f.assertDeliveries(t, 1, 0)
		pending, err := keyed.CurrentAddressConfirm(ctx, confirm, confirmKey)
		if err != nil || pending.Outcome != identity.CommitOutcomeCommitted || pending.AddressID != first.CandidateID {
			t.Fatal("matching retry did not run the lost continuation", pending.Outcome, err)
		}
		f.assertAttached(t, first.CandidateID, 1)
		f.assertDeliveries(t, 1, 1)
		replayed, err := keyed.CurrentAddressConfirm(ctx, confirm, confirmKey)
		if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.CommandID != pending.CommandID || replayed.AddressID != first.CandidateID {
			t.Fatal("second continuation retry did not observe the one command", replayed.Outcome, err)
		}
		f.assertAttached(t, first.CandidateID, 1)
		f.assertDeliveries(t, 1, 1)
	})
}

// An absent original is prepared again only at its retained identity: input
// that differs is refused, a proof spent by another command denies, and two
// concurrent retries produce one effect.
func TestNativeKeyedCurrentAddressAbsentReplayFences(t *testing.T) {
	withNativeCurrentAddressChange(t, func(f *nativeCurrentAddressFixture) {
		ctx, keyed := f.ctx, f.keyed(t)
		lost := f.loseNext(keyed)

		// A re-prepared input naming another candidate is refused.
		request := f.keyedRequest(t)
		key, _ := identity.NewIdempotencyKey([]byte("current-address-differs"))
		lost(false)
		if _, err := keyed.CurrentAddressRequest(ctx, request, key); err == nil {
			t.Fatal("abandoned request committed")
		}
		intent, err := keyed.currentAddressIntent(ctx, request, nil)
		if err != nil {
			t.Fatal(err)
		}
		stage := &keyedCurrentAddressInvocation{service: keyed, prepare: func(ctx context.Context, command identity.CommandID, _ identity.IdentifierID) (*emailManagementPhase, keyedCurrentAddressInput, error) {
			other, _ := identity.NewCommandID()
			selected := request
			selected.Primary.CommandID, selected.Primary.AddressID = command, identity.IdentifierID(other)
			p, err := keyed.native.prepareCurrentAddressRequest(ctx, selected)
			if err != nil {
				return nil, keyedCurrentAddressInput{}, err
			}
			return p, keyedCurrentAddressInput{Schema: 1, RecordID: p.currentAddress.original.Previous.Identifier.ID, Candidate: p.currentAddress.candidate}, nil
		}}
		var forbidden identity.ForbiddenError
		if _, _, result, err := keyed.resolveCurrentAddress(ctx, request.Primary, key, intent, stage); !errors.As(err, &forbidden) || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("differing re-prepared input was not refused", result.Outcome, err)
		}
		f.assertDeliveries(t, 0, 0)
		f.assertProofConsumed(t, request, false)

		// Another command spends the proof; the absent original then denies.
		spent := f.keyedRequest(t)
		spentKey, _ := identity.NewIdempotencyKey([]byte("current-address-spent"))
		lost(false)
		if _, err := keyed.CurrentAddressRequest(ctx, spent, spentKey); err == nil {
			t.Fatal("abandoned request committed")
		}
		otherKey, _ := identity.NewIdempotencyKey([]byte("current-address-spender"))
		if out, err := keyed.CurrentAddressRequest(ctx, spent, otherKey); err != nil || out.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("another key could not spend the proof", err)
		}
		f.assertDeliveries(t, 1, 0)
		if out, err := keyed.CurrentAddressRequest(ctx, spent, spentKey); err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.CandidateID != "" {
			t.Fatal("absent original reused a spent proof", out.Outcome, err)
		}
		f.assertDeliveries(t, 1, 0)

		// Concurrent retries of one absent original: one effect.
		racing := f.keyedRequest(t)
		raceKey, _ := identity.NewIdempotencyKey([]byte("current-address-race"))
		lost(false)
		if _, err := keyed.CurrentAddressRequest(ctx, racing, raceKey); err == nil {
			t.Fatal("abandoned request committed")
		}
		var wg sync.WaitGroup
		results := make([]EmailCurrentAddressRequestResult, 2)
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i], _ = keyed.CurrentAddressRequest(ctx, racing, raceKey)
			}()
		}
		wg.Wait()
		if results[0].Outcome != identity.CommitOutcomeCommitted && results[1].Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("neither concurrent retry ran the original", results[0].Outcome, results[1].Outcome)
		}
		f.assertDeliveries(t, 2, 0)
		settled, err := keyed.CurrentAddressRequest(ctx, racing, raceKey)
		if err != nil || settled.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("settled race did not observe the one command", err)
		}
		f.assertDeliveries(t, 2, 0)
	})
}

// A journaled original that was denied keeps its recovery: a matching retry
// never runs it again. A keyed owner without the admission policy at the
// request-key version is refused at construction.
func TestNativeKeyedCurrentAddressJournaledDenialNeverReruns(t *testing.T) {
	withNativeCurrentAddressChange(t, func(f *nativeCurrentAddressFixture) {
		ctx, keyed := f.ctx, f.keyed(t)
		request := f.keyedRequest(t)
		key, _ := identity.NewIdempotencyKey([]byte("current-address-denied-request"))
		first, err := keyed.CurrentAddressRequest(ctx, request, key)
		if err != nil || first.Outcome != identity.CommitOutcomeCommitted {
			t.Fatal("keyed request", err)
		}
		oldProof, _ := f.proof(t, first.CommandID, f.previous, "identity.email.change-request", kernel.CurrentAddressChangeRequestOperation())
		defer func() {
			_ = oldProof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		}()
		confirm := EmailCurrentAddressConfirmRequest{Primary: f.keyedRequest(t).Primary, Token: oldProof, Network: "192.0.2.11"}
		confirm.Primary.AddressID = first.CandidateID
		confirmKey, _ := identity.NewIdempotencyKey([]byte("current-address-denied-confirm"))
		if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.reject_keyed_child() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.purpose='identity.email.verification-request' THEN RAISE EXCEPTION 'synthetic keyed rollback'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_keyed_child BEFORE INSERT ON identity.delivery_intents FOR EACH ROW EXECUTE FUNCTION public.reject_keyed_child()`); err != nil {
			t.Fatal(err)
		}
		if out, err := keyed.CurrentAddressConfirm(ctx, confirm, confirmKey); err == nil || out.Outcome == identity.CommitOutcomeCommitted {
			t.Fatal("failed child delivery committed", err)
		}
		if _, err := f.pool.Raw().Exec(ctx, `DROP TRIGGER reject_keyed_child ON identity.delivery_intents; DROP FUNCTION public.reject_keyed_child()`); err != nil {
			t.Fatal(err)
		}
		if out, err := keyed.CurrentAddressConfirm(ctx, confirm, confirmKey); err == nil || out.Outcome == identity.CommitOutcomeCommitted || out.AddressID != "" {
			t.Fatal("retry ran a journaled denial again", out.Outcome, err)
		}
		f.assertAttached(t, first.CandidateID, 0)
		f.assertDeliveries(t, 1, 0)

		config := keyed.config()
		mismatched, err := kernel.NewRequestKeyConfig(config.RequestKeys.Namespace, [32]byte{0xd1}, kernel.CommandQueryPolicy{Authorization: config.RequestKeys.Policy.Authorization, Clock: config.RequestKeys.Policy.Clock, PolicyVersion: config.RequestKeys.Policy.PolicyVersion + 1})
		if err != nil {
			t.Fatal(err)
		}
		other, err := NewKeyedEmailManagementConfig(mismatched, [32]byte{0xd2})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewKeyedEmailManagementService(f.service, other); err == nil {
			t.Fatal("keyed current-address owner accepted a request-key policy without its admission policy")
		}
	})
}

func (f *nativeCurrentAddressFixture) keyed(t *testing.T) *KeyedEmailManagementService {
	t.Helper()
	// The shared signin harness already installs the request-key histories.
	keys, err := kernel.NewRequestKeyConfig("current-address-keyed", [32]byte{0xd1}, *f.proofOwner.c.Coordinator.QueryPolicy)
	if err != nil {
		t.Fatal(err)
	}
	config, err := NewKeyedEmailManagementConfig(keys, [32]byte{0xd2})
	if err != nil {
		t.Fatal(err)
	}
	keyed, err := NewKeyedEmailManagementService(f.service, config)
	if err != nil {
		t.Fatal("keyed current-address owner", err)
	}
	keyedDeliveryBaseline.Store(f, f.deliveries(t))
	return keyed
}

// loseNext arms the test seam to abandon the next execution of one stage.
func (f *nativeCurrentAddressFixture) loseNext(keyed *KeyedEmailManagementService) func(confirm bool) {
	var mu sync.Mutex
	armed := map[bool]bool{}
	keyed.lostAcknowledgement = func(confirm bool) error {
		mu.Lock()
		defer mu.Unlock()
		if armed[confirm] {
			armed[confirm] = false
			return identity.UnavailableError{}
		}
		return nil
	}
	return func(confirm bool) {
		mu.Lock()
		defer mu.Unlock()
		armed[confirm] = true
	}
}

func (f *nativeCurrentAddressFixture) keyedRequest(t *testing.T) EmailManagementRequest {
	t.Helper()
	r := f.request(t)
	r.Primary.CommandID, r.Primary.AddressID = "", ""
	return r
}

// keyedDeliveryBaseline holds each fixture's delivery counts when its keyed
// owner was built: the starting signup already queued its own verification.
var keyedDeliveryBaseline sync.Map

func (f *nativeCurrentAddressFixture) deliveries(t *testing.T) [2]int {
	t.Helper()
	var got [2]int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FILTER (WHERE purpose='identity.email.current-address-confirmation'),count(*) FILTER (WHERE purpose='identity.email.verification-request') FROM identity.delivery_intents WHERE tenant_id=$1`, string(f.tenant)).Scan(&got[0], &got[1]); err != nil {
		t.Fatal("delivery counts", err)
	}
	return got
}

// assertDeliveries checks old- and new-address deliveries queued since the
// keyed owner was built.
func (f *nativeCurrentAddressFixture) assertDeliveries(t *testing.T, old, fresh int) {
	t.Helper()
	base, ok := keyedDeliveryBaseline.Load(f)
	if !ok {
		t.Fatal("keyed owner not built")
	}
	got, start := f.deliveries(t), base.([2]int)
	if got[0]-start[0] != old || got[1]-start[1] != fresh {
		t.Fatalf("deliveries since start old=%d new=%d, want %d/%d", got[0]-start[0], got[1]-start[1], old, fresh)
	}
}

func (f *nativeCurrentAddressFixture) assertAttached(t *testing.T, candidate identity.IdentifierID, want int) {
	t.Helper()
	var count int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3`, string(f.tenant), string(f.user), string(candidate)).Scan(&count); err != nil || count != want {
		t.Fatal("candidate attachment", count, want, err)
	}
}

func (f *nativeCurrentAddressFixture) assertProofConsumed(t *testing.T, r EmailManagementRequest, want bool) {
	t.Helper()
	var consumed bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT consumed_command_id IS NOT NULL FROM identity_password.reauthentication_records WHERE proof_id=$1`, string(r.Primary.Proof.Proof.ID)).Scan(&consumed); err != nil || consumed != want {
		t.Fatal("fresh action proof consumption", consumed, want, err)
	}
}

// assertMappings counts request-key mappings held by one actor in the tenant.
func (f *nativeCurrentAddressFixture) assertMappings(t *testing.T, actor string, want int) {
	t.Helper()
	var count int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND actor_id=$2`, string(f.tenant), actor).Scan(&count); err != nil || count != want {
		t.Fatal("request-key mappings", actor, count, want, err)
	}
}
