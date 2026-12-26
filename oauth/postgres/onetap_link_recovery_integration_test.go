//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
)

// A link callback abandoned after its journal entry is reserved, here by the
// caller's context ending inside risk admission, leaves an unfinished
// preparation. Recovery reports it in progress, with nothing linked, the flow
// still issued and its custody unerased: while the lease is live it asks the
// caller to wait for the lease, and after the lease expires the kernel still
// keeps an unattached account-link preparation pending, because a missing
// attachment does not prove the link never ran. A same-key retry then resumes
// the original command and commits it once, and recovery reports that.
func TestOneTapLinkRecoveryReportsAnUnfinishedLink(t *testing.T) {
	f := newOneTapLinkCallbackFixture(t)
	ctx := f.ctx
	var abandon atomic.Pointer[context.CancelFunc]
	c := f.start
	c.Risk = oneTapStartIntegrationRisk(t, f.pool, &oneTapStartCounterBoundary{before: func(ctx context.Context) error {
		if cancel := abandon.Swap(nil); cancel != nil {
			(*cancel)()
			return ctx.Err()
		}
		return nil
	}})
	link, err := NewAssertionOneTapLinkStartService(f.pool, oneTapLinkStartConfig(c, f.oneTapLinkSignedIn.completion))
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewAssertionOneTapLinkCompletionService(link, OneTapLinkCompletionConfig{ConfigurationID: "onetap-link-completion-v1", FlowKeys: map[uint32]session.DigestKey{1: c.Issuance.LookupKey}})
	if err != nil {
		t.Fatal(err)
	}
	started, err := link.StartLink(ctx, f.request(t, "link-unfinished-start"))
	flow, delivered := started.Browser()
	if err != nil || !delivered {
		t.Fatal("start the link flow", err)
	}
	request := f.callback(t, flow, "unfinished-subject")

	abandoned, cancel := context.WithCancel(ctx)
	defer cancel()
	abandon.Store(&cancel)
	if result, err := completion.Link(abandoned, request); err == nil || result.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("an abandoned link callback committed", result.Outcome, err)
	}
	if abandon.Load() != nil {
		t.Fatal("the link callback never reached risk admission")
	}
	query, err := completion.LinkRecoveryQuery(ctx, flow.FlowID, oneTapLinkUser)
	if err != nil {
		t.Fatal(err)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(query.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var state string
	var live bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state,lease_until>clock_timestamp() FROM identity.commands WHERE command_id=$1`, command).Scan(&state, &live); err != nil || state != "pending" || !live {
		t.Fatal("the abandoned link callback did not leave its journal entry pending under a live lease", state, live, err)
	}
	untouched := func(when string) {
		t.Helper()
		if f.linked(t, oneTapLinkUser, "unfinished-subject") != 0 {
			t.Fatal("an unfinished link callback linked", when)
		}
		if state, erased := f.flowState(t, flow.FlowID); state != "issued" || erased {
			t.Fatal("an unfinished link callback consumed its flow or erased its custody", when, state, erased)
		}
	}
	untouched("after abandonment")
	caller := oneTapLinkRecoveryCaller(oneTapLinkUser, flow.FlowID)

	pending, err := completion.RecoverLink(ctx, query, caller)
	if err != nil || pending.Outcome != identity.CommitOutcomeInProgress || pending.CommandID != query.CommandID || pending.RetryAfter <= 0 {
		t.Fatal("a live unfinished link was not reported in progress with a retry delay", pending.Outcome, pending.RetryAfter, err)
	}
	untouched("after live recovery")

	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.commands SET lease_until=clock_timestamp()-interval '1 second' WHERE command_id=$1`, command); err != nil {
		t.Fatal(err)
	}
	expired, err := completion.RecoverLink(ctx, query, caller)
	if err != nil || expired.Outcome != identity.CommitOutcomeInProgress || expired.CommandID != query.CommandID || expired.RetryAfter >= pending.RetryAfter {
		t.Fatal("an expired unfinished link was not kept pending for a prompt retry", expired.Outcome, expired.RetryAfter, err)
	}
	untouched("after expired recovery")

	retry, err := completion.Link(ctx, request)
	if err != nil || retry.Outcome != identity.CommitOutcomeCommitted || retry.CommandID != query.CommandID {
		t.Fatal("a same-key retry did not resume and commit the original link command", retry.Outcome, err)
	}
	if f.linked(t, oneTapLinkUser, "unfinished-subject") != 1 {
		t.Fatal("the resumed link callback did not link exactly once")
	}
	if state, erased := f.flowState(t, flow.FlowID); state != "consumed" || !erased {
		t.Fatal("the resumed link callback did not consume its flow and erase its custody", state, erased)
	}
	var commands int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE purpose=$1`, oneTapCallbackPurpose).Scan(&commands); err != nil || commands != 1 {
		t.Fatal("the resumed link callback journaled another command", commands, err)
	}
	recovered, err := completion.RecoverLink(ctx, query, caller)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || recovered.CommandID != query.CommandID {
		t.Fatal("the resumed link outcome was not recovered as committed", recovered.Outcome, err)
	}
	// The browser that holds the link flow cookie recovers the same commit,
	// although the link ended the session that started it; a wrong cookie
	// cannot read it.
	own, err := completion.RecoverFlowLink(ctx, flow.FlowID, request.FlowCookie)
	if err != nil || own.Outcome != identity.CommitOutcomeCommitted || own.CommandID != query.CommandID {
		t.Fatal("the flow-bound recovery did not report the commit", own.Outcome, err)
	}
	if foreign, err := completion.RecoverFlowLink(ctx, flow.FlowID, auth.NewBearerCredential("AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE")); err == nil || foreign.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a foreign flow cookie recovered the link", foreign.Outcome, err)
	}
	// Another flow's own cookie cannot read this flow, and an anonymous
	// sign-in flow's cookie reads nothing even for its own flow.
	_, anonymous := oneTapStartIntegrationRequest(t, "link-recovery-anonymous")
	signin, err := f.signin.Start(ctx, anonymous)
	signinFlow, delivered := signin.Browser()
	if err != nil || !delivered {
		t.Fatal("start an anonymous sign-in flow", err)
	}
	signinCookie, err := signinFlow.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	if read, err := completion.RecoverFlowLink(ctx, signinFlow.FlowID, auth.NewBearerCredential(signinCookie)); err == nil || read.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("an anonymous sign-in flow recovered a link", read.Outcome, err)
	}
	if crossed, err := completion.RecoverFlowLink(ctx, flow.FlowID, auth.NewBearerCredential(signinCookie)); err == nil || crossed.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("another flow's cookie recovered this link", crossed.Outcome, err)
	}
}

// Flow-bound recovery refuses a second user's own link-flow cookie for the
// first user's committed link, and the first user's own cookie once its flow
// has expired: possession is bound to the exact flow and its original life.
func TestOneTapLinkFlowRecoveryRefusesAnotherUsersFlowAndExpiry(t *testing.T) {
	f := newOneTapLinkCallbackFixture(t)
	ctx := f.ctx
	started, err := f.link.StartLink(ctx, f.request(t, "flow-recovery-first"))
	flow, delivered := started.Browser()
	if err != nil || !delivered {
		t.Fatal("start the link flow", err)
	}
	// The second user starts before the first user's link commits, which
	// ends the first user's session.
	otherRequest := f.request(t, "flow-recovery-second")
	otherRequest.Session, otherRequest.CSRFToken = auth.NewBearerCredential(f.other.bearer), f.other.csrf
	other, err := f.link.StartLink(ctx, otherRequest)
	otherFlow, delivered := other.Browser()
	if err != nil || !delivered {
		t.Fatal("start the second user's link flow", err)
	}
	otherCookie, err := otherFlow.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	request := f.callback(t, flow, "flow-recovery-subject")
	if result, err := f.completion.Link(ctx, request); err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("link the flow", result.Outcome, err)
	}
	if own, err := f.completion.RecoverFlowLink(ctx, flow.FlowID, request.FlowCookie); err != nil || own.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("the flow's own cookie did not recover the commit", own.Outcome, err)
	}
	var crossed identity.ForbiddenError
	if stolen, err := f.completion.RecoverFlowLink(ctx, flow.FlowID, auth.NewBearerCredential(otherCookie)); !errors.As(err, &crossed) || stolen.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("a second user's link-flow cookie recovered the first user's link", stolen.Outcome, err)
	}
	// A service whose clock sits just inside the flow's life still recovers
	// it, and the same service past the expiry refuses it as forbidden, so the
	// refusal is the flow's expiry, not a misconfigured service.
	at := func(now time.Time) *OneTapLinkCompletionService {
		t.Helper()
		late := f.start
		late.Issuance.Clock = oneTapCallbackGrantClock{now: now}
		lateLink, err := NewAssertionOneTapLinkStartService(f.pool, oneTapLinkStartConfig(late, f.oneTapLinkSignedIn.completion))
		if err != nil {
			t.Fatal(err)
		}
		completion, err := NewAssertionOneTapLinkCompletionService(lateLink, OneTapLinkCompletionConfig{ConfigurationID: "onetap-link-completion-v1", FlowKeys: map[uint32]session.DigestKey{1: late.Issuance.LookupKey}})
		if err != nil {
			t.Fatal(err)
		}
		return completion
	}
	if inside, err := at(flow.ExpiresAt.Add(-time.Second)).RecoverFlowLink(ctx, flow.FlowID, request.FlowCookie); err != nil || inside.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("a flow inside its life was not recovered by the shifted service", inside.Outcome, err)
	}
	var forbidden identity.ForbiddenError
	if expired, err := at(flow.ExpiresAt.Add(time.Second)).RecoverFlowLink(ctx, flow.FlowID, request.FlowCookie); !errors.As(err, &forbidden) || expired.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("an expired flow's cookie was not refused as forbidden", expired.Outcome, err)
	}
}
