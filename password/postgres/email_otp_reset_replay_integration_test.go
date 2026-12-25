//go:build integration

package passwordpostgres

import (
	"strconv"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/otp"
)

// KeyedSendReplay answers true only for the caller's own browser, the exact
// intent and a committed send, identically for registered and absent
// addresses, and a probe-true replay issues nothing new.
func TestEmailOTPResetKeyedSendReplay(t *testing.T) {
	withNativeEmailOTPReset(t, func(f *nativeEmailOTPResetFixture) {
		caller := authorization.DecisionContext{PolicyRevision: 3, CorrelationID: "replay-probe", Request: authorization.Request{Tenant: signinTestTenant, Action: "identity.otp.send", Subject: authorization.Subject{ID: signinTestActor, Kind: authorization.SubjectServiceAccount}, Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.otp.send"}}}
		effects := func() [4]int {
			t.Helper()
			var out [4]int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM identity.commands),(SELECT count(*) FROM identity.delivery_intents),(SELECT count(*) FROM audit.records),(SELECT count(*) FROM public.identity_outbox_bindings)`).Scan(&out[0], &out[1], &out[2], &out[3]); err != nil {
				t.Fatal("reset effects unavailable", err)
			}
			return out
		}
		probe := func(r otp.SendRequest) bool {
			t.Helper()
			replayed, err := f.service.KeyedSendReplay(f.ctx, r)
			if replayed && err != nil {
				t.Fatal("probe returned true with an error", err)
			}
			return replayed
		}
		// Each send keeps one challenge: a real one for the registered
		// address and a never-delivered decoy for the absent one.
		challenges := func() [2]int {
			t.Helper()
			var out [2]int
			if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FILTER (WHERE NOT decoy),count(*) FILTER (WHERE decoy) FROM email_reset_codes.challenges`).Scan(&out[0], &out[1]); err != nil {
				t.Fatal("reset challenges unavailable", err)
			}
			return out
		}
		for i, address := range []string{f.canonical, "absent-reset@example.test"} {
			beforeChallenges := challenges()
			flow := f.browserFor(t, address)
			destination, err := otp.NewDestinationInput(address)
			if err != nil {
				t.Fatal(err)
			}
			key, err := identity.NewIdempotencyKey([]byte("reset-replay-probe-" + strconv.Itoa(i)))
			if err != nil {
				t.Fatal(err)
			}
			request := otp.SendRequest{TenantID: signinTestTenant, Caller: caller, Flow: flow, Channel: otp.ChannelEmail, Destination: destination, Purpose: otp.PurposePasswordReset, TargetID: "identity.otp.password-reset", Network: "192.0.2.13", Device: "replay-probe-device", IdempotencyKey: key}
			if probe(request) {
				t.Fatal("probe true before any send", address)
			}
			sent, err := f.service.Send(f.ctx, request)
			if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
				t.Fatal("reset send did not commit", address, err)
			}
			if !probe(request) {
				t.Fatal("probe false for a committed send", address)
			}
			kept := [2]int{beforeChallenges[0] + 1, beforeChallenges[1]}
			if i == 1 {
				kept = [2]int{beforeChallenges[0], beforeChallenges[1] + 1}
			}
			if got := challenges(); got != kept {
				t.Fatal("reset send did not keep exactly its one challenge", address, beforeChallenges, got)
			}
			// A probe-true replay only returns the stored receipt.
			before := effects()
			if replay, err := f.service.Send(f.ctx, request); err != nil || replay != sent || effects() != before {
				t.Fatal("probe-true replay issued new work", address, err)
			}
			// The answer survives a restarted owner.
			base, err := NewResetService(f.pool, f.config, f.keys)
			if err != nil {
				t.Fatal(err)
			}
			restarted, err := NewEmailOTPResetService(base, f.selected)
			if err != nil {
				t.Fatal(err)
			}
			if replayed, err := restarted.KeyedSendReplay(f.ctx, request); err != nil || !replayed {
				t.Fatal("restarted probe lost the committed send", address, err)
			}
			// A changed intent never matches.
			changed := request
			changed.Device = "another-device"
			if probe(changed) {
				t.Fatal("probe true for a changed intent", address)
			}
			// Another genuine browser with the same key and address never
			// matches: the intent binds the original pre-auth command.
			other := request
			other.Flow = f.browserFor(t, address)
			if probe(other) {
				t.Fatal("probe true for another browser", address)
			}
			// Nor does the original flow ID with another browser's cookie: the
			// cookie must authenticate against the stored pre-auth digest.
			_, id, _, err := flow.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			_, _, cookie, err := other.Flow.Bindings()
			if err != nil {
				t.Fatal(err)
			}
			forged := request
			if forged.Flow, err = otp.NewPreAuthSendFlow(identity.PreAuthTransactionID(id), cookie); err != nil {
				t.Fatal(err)
			}
			if probe(forged) {
				t.Fatal("probe true for a foreign cookie on the original flow", address)
			}
			// A journaled send-limited refusal is not committed.
			limitedKey, err := identity.NewIdempotencyKey([]byte("reset-replay-limited-" + strconv.Itoa(i)))
			if err != nil {
				t.Fatal(err)
			}
			limited := request
			limited.IdempotencyKey = limitedKey
			if _, err := f.service.Send(f.ctx, limited); err == nil {
				t.Fatal("a second send inside the interval was not refused", address)
			}
			if probe(limited) {
				t.Fatal("probe true for a refused send", address)
			}
		}
	})
}
