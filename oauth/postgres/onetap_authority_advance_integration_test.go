//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
	database "github.com/faustbrian/go-postgres"
)

// oneTapAssertionSignin starts one anonymous sign-in flow and returns its
// assertion callback request for the fixture's linked generic subject.
func oneTapAssertionSignin(t *testing.T, ctx context.Context, start *OneTapStartService, signing func(OneTapBrowserStart) []byte, key string) (OneTapBrowserStart, OneTapAssertionCallbackRequest) {
	t.Helper()
	_, request := oneTapStartIntegrationRequest(t, key)
	started, err := start.Start(ctx, request)
	flow, delivered := started.Browser()
	if err != nil || !delivered {
		t.Fatal("start the sign-in flow", err)
	}
	wire, err := flow.Token.Reveal()
	if err != nil {
		t.Fatal(err)
	}
	return flow, OneTapAssertionCallbackRequest{FlowID: flow.FlowID, FlowCookie: auth.NewBearerCredential(wire), Network: netip.MustParseAddr("192.0.2.19"), Device: "trusted-onetap-browser",
		Callback: onetap.AssertionCallback{Origin: flow.Origin, CSRFCookies: []string{"browser-csrf"}, CSRFBody: []string{"browser-csrf"},
			Assertion: oauth.SignedAssertion{IDToken: signing(flow)}}}
}

func oneTapAdvanceAuthority(t *testing.T, ctx context.Context, pool *database.Pool, statement string) {
	t.Helper()
	if tag, err := pool.Raw().Exec(ctx, statement); err != nil || tag.RowsAffected() != 1 {
		t.Fatal("advance the directory authority", err)
	}
}

// A One Tap flow completes only while the directory authority it started
// under is current. A global or tenant authority advance, such as a
// compromise or a global logout, ends every earlier sign-in and link flow; a
// flow started after the advance completes.
func TestOneTapFlowsEndWithTheirStartAuthority(t *testing.T) {
	for name, statement := range map[string]string{
		"global": `UPDATE identity.global_authorities SET version=version+1 WHERE authority_id='onetap-deployment'`,
		"tenant": `UPDATE identity.tenant_authorities SET version=version+1 WHERE tenant_id='` + string(oneTapStartTenant) + `'`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newOneTapLinkCallbackFixture(t)
			ctx, pool := f.ctx, f.pool
			if _, err := pool.Raw().Exec(ctx, `UPDATE identity.accounts SET provider='test-issuer',issuer='https://issuer.example',subject='stable-generic-subject',
 subject_key=sha256(convert_to('11:test-issuer22:https://issuer.example22:stable-generic-subject','UTF8')) WHERE tenant_id=$1 AND account_id='google-account'`, oneTapStartTenant); err != nil {
				t.Fatal(err)
			}
			signing := func(flow OneTapBrowserStart) []byte { return oneTapGenericAssertion(t, f.signing, flow) }
			signinCompletion := f.signinCompletion
			_, signin := oneTapAssertionSignin(t, ctx, f.signin, signing, "advance-signin-before")
			_, link := f.started(t, "advance-link-before", "advance-subject")
			oneTapAdvanceAuthority(t, ctx, pool, statement)

			sessionsBefore := oneTapSessionCount(t, ctx, pool)
			var forbidden identity.ForbiddenError
			if _, err := signinCompletion.AssertionCallback(ctx, signin); !errors.As(err, &forbidden) {
				t.Fatal("a sign-in flow started before the advance completed", err)
			}
			oneTapRequireFlowUntouched(t, ctx, pool, signin.FlowID)
			if oneTapSessionCount(t, ctx, pool) != sessionsBefore {
				t.Fatal("a refused sign-in flow issued a session")
			}
			// The signed-in link half was already refused by the original
			// session's credential fence, since the advance revokes that
			// session; the authority check moves the refusal ahead of the
			// callback reservation.
			if _, err := f.completion.Link(ctx, link); !errors.As(err, &forbidden) {
				t.Fatal("a link flow started before the advance completed", err)
			}
			if f.linked(t, oneTapLinkUser, "advance-subject") != 0 {
				t.Fatal("a refused link flow linked")
			}

			_, after := oneTapAssertionSignin(t, ctx, f.signin, signing, "advance-signin-after")
			if result, err := signinCompletion.AssertionCallback(ctx, after); err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted {
				t.Fatal("a sign-in flow started after the advance did not complete", err)
			}
		})
	}
}

func oneTapSessionCount(t *testing.T, ctx context.Context, pool *database.Pool) int {
	t.Helper()
	var n int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM onetap_sessions.sessions`).Scan(&n); err != nil {
		t.Fatal("count sessions", err)
	}
	return n
}

// oneTapRequireFlowUntouched requires a refused callback to leave its flow
// issued and its callback custody unerased.
func oneTapRequireFlowUntouched(t *testing.T, ctx context.Context, pool *database.Pool, flow identity.PreAuthTransactionID) {
	t.Helper()
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(flow))
	if err != nil {
		t.Fatal(err)
	}
	var untouched bool
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='issued' FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2)
 AND (SELECT proof_ciphertext IS NOT NULL AND erased_at IS NULL FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$3)`,
		oneTapStartTenant, string(flow), id).Scan(&untouched); err != nil || !untouched {
		t.Fatal("a refused callback consumed its flow or erased its custody", err)
	}
}

// Custody sealed without the start's authority versions predates the rule
// and cannot prove the flow survived an advance; the callback refuses it.
func TestOneTapCallbackRefusesCustodyWithoutStartAuthority(t *testing.T) {
	f := newOneTapLinkCallbackFixture(t)
	ctx, pool := f.ctx, f.pool
	if _, err := pool.Raw().Exec(ctx, `UPDATE identity.accounts SET provider='test-issuer',issuer='https://issuer.example',subject='stable-generic-subject',
 subject_key=sha256(convert_to('11:test-issuer22:https://issuer.example22:stable-generic-subject','UTF8')) WHERE tenant_id=$1 AND account_id='google-account'`, oneTapStartTenant); err != nil {
		t.Fatal(err)
	}
	flow, request := oneTapAssertionSignin(t, ctx, f.signin, func(flow OneTapBrowserStart) []byte { return oneTapGenericAssertion(t, f.signing, flow) }, "legacy-custody")
	id, err := base64.RawURLEncoding.Strict().DecodeString(string(flow.FlowID))
	if err != nil {
		t.Fatal(err)
	}
	var origin, ciphertext []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT origin_command_id,proof_ciphertext FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$2`, oneTapStartTenant, id).Scan(&origin, &ciphertext); err != nil {
		t.Fatal(err)
	}
	_, browser, _, err := f.signin.readOneTapCallbackBrowser(ctx, flow.FlowID, request.FlowCookie, f.completion.config.FlowKeys)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := f.signin.loadOneTapCallbackGrant(ctx, browser)
	if err != nil {
		t.Fatal(err)
	}
	defer grant.Proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
	aad, err := f.signin.callbackAAD(grant.Original, browser.Transaction.Binding.ExpiresAt)
	if err != nil {
		t.Fatal(err)
	}
	var stored oneTapStoredCallbackGrant
	if err := f.signin.openOneTap(ctx, aad, ciphertext, 65536, &stored); err != nil {
		t.Fatal(err)
	}
	stored.GlobalVersion, stored.TenantVersion = 0, 0
	legacy, err := f.signin.sealOneTap(ctx, aad, stored, 65536)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Raw().Exec(ctx, `UPDATE onetap_oauth.onetap_callback_grants SET proof_ciphertext=$3 WHERE tenant_id=$1 AND flow_id=$2`, oneTapStartTenant, id, legacy); err != nil {
		t.Fatal(err)
	}
	var forbidden identity.ForbiddenError
	if _, err := f.signinCompletion.AssertionCallback(ctx, request); !errors.As(err, &forbidden) {
		t.Fatal("custody without the start's authority versions completed", err)
	}
	_ = origin
}
