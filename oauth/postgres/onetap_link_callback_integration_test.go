//go:build integration

package postgres

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
	"github.com/faustbrian/go-identity/session"
)

func oneTapLinkAssertion(t *testing.T, key *rsa.PrivateKey, flow OneTapBrowserStart, subject string) []byte {
	t.Helper()
	now := time.Now().UTC()
	payload, err := json.Marshal(map[string]any{"iss": "https://issuer.example", "sub": subject, "aud": flow.ClientID, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": flow.Nonce})
	if err != nil {
		t.Fatal(err)
	}
	message := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"test-key"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(message))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return []byte(message + "." + base64.RawURLEncoding.EncodeToString(signature))
}

type oneTapLinkCallbackFixture struct {
	oneTapLinkSignedIn
	completion *OneTapLinkCompletionService
}

func newOneTapLinkCallbackFixture(t *testing.T) oneTapLinkCallbackFixture {
	t.Helper()
	f := oneTapLinkSignedInFixture(t)
	completion, err := NewAssertionOneTapLinkCompletionService(f.link, OneTapLinkCompletionConfig{ConfigurationID: "onetap-link-completion-v1", FlowKeys: map[uint32]session.DigestKey{1: f.start.Issuance.LookupKey}})
	if err != nil {
		t.Fatal("configure link completion", err)
	}
	return oneTapLinkCallbackFixture{oneTapLinkSignedIn: f, completion: completion}
}

// started returns a committed link flow of the fixture user and the link
// callback request completing it with subject, from that user's own session.
func (f oneTapLinkCallbackFixture) started(t *testing.T, key, subject string) (OneTapBrowserStart, OneTapLinkCallbackRequest) {
	t.Helper()
	result, err := f.link.StartLink(f.ctx, f.request(t, key))
	flow, delivered := result.Browser()
	if err != nil || !delivered {
		t.Fatal("start the link flow", err)
	}
	return flow, f.callback(t, flow, subject)
}

func (f oneTapLinkCallbackFixture) callback(t *testing.T, flow OneTapBrowserStart, subject string) OneTapLinkCallbackRequest {
	t.Helper()
	wire, err := flow.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return OneTapLinkCallbackRequest{FlowID: flow.FlowID, FlowCookie: auth.NewBearerCredential(wire), Session: auth.NewBearerCredential(f.bearer), CSRFToken: f.csrf,
		Network: netip.MustParseAddr("192.0.2.19"), Device: "trusted-onetap-browser",
		Callback: onetap.AssertionCallback{Origin: flow.Origin, CSRFCookies: []string{"browser-csrf"}, CSRFBody: []string{"browser-csrf"},
			Assertion: oauth.SignedAssertion{IDToken: oneTapLinkAssertion(t, f.signing, flow, subject)}}}
}

func (f oneTapLinkCallbackFixture) linked(t *testing.T, user, subject string) int {
	t.Helper()
	var n int
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.accounts a JOIN identity.account_credentials m USING(tenant_id,user_id,account_id)
 JOIN identity.credential_references c ON c.tenant_id=m.tenant_id AND c.user_id=m.user_id AND c.credential_id=m.credential_id
 WHERE a.tenant_id=$1 AND a.user_id=$2 AND a.provider='test-issuer' AND a.issuer='https://issuer.example' AND a.subject=$3 AND a.linked AND c.kind=3 AND c.owner='identity/oauth' AND c.enabled`,
		oneTapStartTenant, user, subject).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f oneTapLinkCallbackFixture) flowState(t *testing.T, flow identity.PreAuthTransactionID) (string, bool) {
	t.Helper()
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(flow))
	if err != nil {
		t.Fatal(err)
	}
	var state string
	var erased bool
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT
 (SELECT state FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2),
 (SELECT erased_at IS NOT NULL AND proof_ciphertext IS NULL FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$3)`,
		oneTapStartTenant, string(flow), id).Scan(&state, &erased); err != nil {
		t.Fatal(err)
	}
	return state, erased
}

// The signed-in user's own link callback links a previously unseen provider
// subject to that user, consumes the flow and grant once and issues no
// session; a retry cannot link again.
func TestOneTapLinkCallbackLinksOnlyTheSignedInUser(t *testing.T) {
	f := newOneTapLinkCallbackFixture(t)
	ctx := f.ctx
	var sessionsBefore int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM onetap_sessions.sessions`).Scan(&sessionsBefore); err != nil {
		t.Fatal(err)
	}
	flow, request := f.started(t, "link-callback-original", "linked-subject")

	// Another user's own session cannot complete this user's flow.
	foreign := request
	foreign.Session, foreign.CSRFToken = auth.NewBearerCredential(f.other.bearer), f.other.csrf
	if _, err := f.completion.Link(ctx, foreign); err == nil {
		t.Fatal("another signed-in user completed the link flow")
	}
	wrongCSRF := request
	wrongCSRF.CSRFToken = f.other.csrf
	if _, err := f.completion.Link(ctx, wrongCSRF); err == nil {
		t.Fatal("a foreign CSRF token completed the link flow")
	}
	if state, erased := f.flowState(t, flow.FlowID); state != "issued" || erased || f.linked(t, oneTapLinkUser, "linked-subject")+f.linked(t, oneTapLinkOtherUser, "linked-subject") != 0 {
		t.Fatal("a refused link callback left effects", state, erased)
	}

	result, err := f.completion.Link(ctx, request)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Replayed {
		t.Fatal("the user's own link callback did not commit", err)
	}
	if f.linked(t, oneTapLinkUser, "linked-subject") != 1 {
		t.Fatal("the provider subject was not linked to the signed-in user")
	}
	if state, erased := f.flowState(t, flow.FlowID); state != "consumed" || !erased {
		t.Fatal("the link did not consume its flow and erase its grant", state, erased)
	}
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(result.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var grants, audits, events, sessions int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM public.capability_identity_one_use WHERE purpose='identity.oauth.onetap-link-callback' AND uses=1 AND state='finalized'),
 (SELECT count(*) FROM audit.identity_command_bindings WHERE command_id=$1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$1),
 (SELECT count(*) FROM onetap_sessions.sessions)`, command).Scan(&grants, &audits, &events, &sessions); err != nil || grants != 1 || audits != 1 || events != 1 || sessions != sessionsBefore {
		t.Fatal("the link did not commit exactly its grant, audit and lifecycle without a session", grants, audits, events, sessions, err)
	}

	// The flow and grant are single use: a retry after a lost response is
	// refused, and the outcome is recovered from the original command.
	var forbidden identity.ForbiddenError
	if _, err := f.completion.Link(ctx, request); !errors.As(err, &forbidden) {
		t.Fatal("a link retry was not refused", err)
	}
	query, err := f.completion.LinkRecoveryQuery(ctx, flow.FlowID, oneTapLinkUser)
	if err != nil || query.CommandID != result.CommandID {
		t.Fatal("the recovery query did not derive the original link command", err)
	}
	recovered, err := f.completion.RecoverLink(ctx, query, oneTapLinkRecoveryCaller(oneTapLinkUser, flow.FlowID))
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.CommandID != result.CommandID {
		t.Fatal("the committed link outcome was not recovered", err)
	}
	// Another user's derivation names a different command with no outcome.
	foreignQuery, err := f.completion.LinkRecoveryQuery(ctx, flow.FlowID, oneTapLinkOtherUser)
	if err != nil || foreignQuery.CommandID == result.CommandID {
		t.Fatal("another user derived the original link command", err)
	}
	if foreignOutcome, err := f.completion.RecoverLink(ctx, foreignQuery, oneTapLinkRecoveryCaller(oneTapLinkOtherUser, flow.FlowID)); err == nil && foreignOutcome.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("another user recovered the link outcome")
	}
	// The victim's real query under another user's caller is refused.
	if stolen, err := f.completion.RecoverLink(ctx, query, oneTapLinkRecoveryCaller(oneTapLinkOtherUser, flow.FlowID)); !errors.As(err, &forbidden) || stolen.CommandID != "" {
		t.Fatal("another user's caller recovered the victim's link outcome", err)
	}
	if f.linked(t, oneTapLinkUser, "linked-subject") != 1 {
		t.Fatal("a link retry linked again")
	}
}

// Linking refuses a subject already linked to another user, a sign-in flow
// driven into the link callback, and a user who enrolled MFA after starting.
func TestOneTapLinkCallbackRefusals(t *testing.T) {
	f := newOneTapLinkCallbackFixture(t)
	ctx := f.ctx

	// The generic subject collision policy: a subject linked to another user
	// is never moved to the signed-in user.
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity.accounts SET provider=$2::text,issuer=$3::text,subject=$4::text,subject_key=sha256(convert_to(octet_length($2::text)::text||':'||$2::text||octet_length($3::text)::text||':'||$3::text||octet_length($4::text)::text||':'||$4::text,'UTF8')) WHERE tenant_id=$1 AND account_id='google-account'`, oneTapStartTenant, "test-issuer", "https://issuer.example", "occupied-subject"); err != nil {
		t.Fatal(err)
	}
	occupied, request := f.started(t, "link-occupied", "occupied-subject")
	if _, err := f.completion.Link(ctx, request); err == nil {
		t.Fatal("a subject linked to another user was linked again")
	}
	if state, erased := f.flowState(t, occupied.FlowID); state != "issued" || erased || f.linked(t, oneTapLinkUser, "occupied-subject") != 0 {
		t.Fatal("a refused collision left effects", state, erased)
	}

	// A sign-in grant and flow cannot be completed as a link.
	_, browser := oneTapStartIntegrationRequest(t, "anonymous-into-link")
	signin, err := f.signin.Start(ctx, browser)
	anonymous, delivered := signin.Browser()
	if err != nil || !delivered {
		t.Fatal("start an anonymous sign-in flow", err)
	}
	if _, err := f.completion.Link(ctx, f.callback(t, anonymous, "fresh-subject")); err == nil {
		t.Fatal("a sign-in flow was completed as a link")
	}
	if state, erased := f.flowState(t, anonymous.FlowID); state != "issued" || erased {
		t.Fatal("a refused sign-in flow was consumed", state, erased)
	}

	// A link flow cannot be completed as an anonymous sign-in.
	linkFlow, linkRequest := f.started(t, "link-into-signin", "fresh-subject")
	if _, err := f.signinCompletion.AssertionCallback(ctx, OneTapAssertionCallbackRequest{FlowID: linkFlow.FlowID, FlowCookie: linkRequest.FlowCookie,
		Network: linkRequest.Network, Device: linkRequest.Device, Callback: linkRequest.Callback}); err == nil {
		t.Fatal("a link flow was completed as an anonymous sign-in")
	}
	if state, erased := f.flowState(t, linkFlow.FlowID); state != "issued" || erased {
		t.Fatal("a refused anonymous completion consumed the link flow", state, erased)
	}

	// MFA enrolled between the start and the callback refuses the link.
	enrolled, request := f.started(t, "link-mfa-after-start", "fresh-subject")
	if _, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET active_factors=1 WHERE tenant_id=$1 AND user_id=$2`, oneTapStartTenant, oneTapLinkUser); err != nil {
		t.Fatal(err)
	}
	if _, err := f.completion.Link(ctx, request); err == nil {
		t.Fatal("a user who enrolled MFA after the start linked a provider")
	}
	if state, erased := f.flowState(t, enrolled.FlowID); state != "issued" || erased || f.linked(t, oneTapLinkUser, "fresh-subject") != 0 {
		t.Fatal("a refused MFA-enrolled link left effects", state, erased)
	}
}

func oneTapLinkRecoveryCaller(user identity.UserID, flow identity.PreAuthTransactionID) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: oneTapStartTenant,
		Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: oneTapCallbackPurpose,
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}, Environment: authorization.Environment{Time: time.Now().UTC()}}}
}

// A factor generation that changes after the owner's factor read is refused
// by the Work-level fence in the start and in the link callback, with no
// effects.
func TestOneTapLinkFactorFenceRefusesChangesInsideWork(t *testing.T) {
	f := newOneTapLinkCallbackFixture(t)
	ctx := f.ctx
	// The counter seam runs in risk admission: after the owner's own factor
	// read and before its protected Work.
	var armed atomic.Bool
	c := f.start
	c.Risk = oneTapStartIntegrationRisk(t, f.pool, &oneTapStartCounterBoundary{before: func(ctx context.Context) error {
		if !armed.Load() {
			return nil
		}
		_, err := f.pool.Raw().Exec(ctx, `UPDATE identity_mfa.factor_authorities SET version=version+1 WHERE tenant_id=$1 AND user_id=$2`, oneTapStartTenant, oneTapLinkUser)
		return err
	}})
	link, err := NewAssertionOneTapLinkStartService(f.pool, oneTapLinkStartConfig(c, f.oneTapLinkSignedIn.completion))
	if err != nil {
		t.Fatal(err)
	}
	completion, err := NewAssertionOneTapLinkCompletionService(link, OneTapLinkCompletionConfig{ConfigurationID: "onetap-link-completion-v1", FlowKeys: map[uint32]session.DigestKey{1: c.Issuance.LookupKey}})
	if err != nil {
		t.Fatal(err)
	}
	version := func() uint64 {
		t.Helper()
		var v uint64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT version FROM identity_mfa.factor_authorities WHERE tenant_id=$1 AND user_id=$2`, oneTapStartTenant, oneTapLinkUser).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	var forbidden identity.ForbiddenError
	flows, grants, linkGrants := oneTapLinkStartCounts(t, f.oneTapLinkSignedIn)
	before := version()
	armed.Store(true)
	if _, err := link.StartLink(ctx, f.request(t, "link-factor-race-start")); !errors.As(err, &forbidden) {
		t.Fatal("a factor change inside the start's Work was not refused by the fence", err)
	}
	armed.Store(false)
	if version() <= before {
		t.Fatal("the start's factor generation did not advance after its read")
	}
	if after, afterGrants, afterLink := oneTapLinkStartCounts(t, f.oneTapLinkSignedIn); after != flows || afterGrants != grants || afterLink != linkGrants {
		t.Fatal("a refused start left effects", after, afterGrants, afterLink)
	}
	started, err := link.StartLink(ctx, f.request(t, "link-factor-race-callback"))
	flow, delivered := started.Browser()
	if err != nil || !delivered {
		t.Fatal("start the link flow", err)
	}
	request := f.callback(t, flow, "raced-subject")
	before = version()
	armed.Store(true)
	if _, err := completion.Link(ctx, request); !errors.As(err, &forbidden) {
		t.Fatal("a factor change inside the callback's Work was not refused by the fence", err)
	}
	armed.Store(false)
	if version() <= before {
		t.Fatal("the callback's factor generation did not advance after its read")
	}
	if state, erased := f.flowState(t, flow.FlowID); state != "issued" || erased || f.linked(t, oneTapLinkUser, "raced-subject") != 0 {
		t.Fatal("a refused callback left effects", state, erased)
	}
}
