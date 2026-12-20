//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	bearerauth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	magichttp "github.com/faustbrian/go-identity/http/magiclink"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/magiclink"
	"github.com/faustbrian/go-identity/reference"
)

// Select real original issuance and real elapsed expiry, with unchanged native
// browser/session, signing, transport and primary-clock owners. No token body is
// inspected or forged, no clock is advanced and no table is edited by a fixture.
func TestReferencePostgresMagicLinkExpiryHTTPS(t *testing.T) {
	for _, prospective := range []bool{false, true} {
		name := "fresh-signin"
		if prospective {
			name = "fresh-signup"
		}
		t.Run(name, func(t *testing.T) {
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true}, false, true, false, false, prospective)
		})
	}
	for _, prospective := range []bool{false, true} {
		name := "signin"
		if prospective {
			name = "prospective-signup"
		}
		t.Run(name, func(t *testing.T) {
			fixture := &referenceMagicLinkExpiryFixture{}
			proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, magicLinkExpiry: fixture}, false, true, false, false, prospective)
			if !fixture.expired || !fixture.foreign || !fixture.invalid || !fixture.superseded {
				t.Fatal("original expiry profile did not prove every selected denial")
			}
		})
	}
}

type referenceMagicLinkExpiryContextKey struct{}
type referenceMagicLinkExpiryFixture struct{ expired, foreign, invalid, superseded bool }

func referenceMagicLinkExpiry(ctx context.Context) *referenceMagicLinkExpiryFixture {
	fixture, _ := ctx.Value(referenceMagicLinkExpiryContextKey{}).(*referenceMagicLinkExpiryFixture)
	return fixture
}
func (*referenceMagicLinkExpiryFixture) configureStore(c *reference.StoreConfiguration) {
	c.MagicLink.Request.Lifetime = 3 * time.Second
}

func (fixture *referenceMagicLinkExpiryFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, config reference.StoreConfiguration, invoke func(string, any, []*http.Cookie, string) (*http.Response, []byte), flow sessionhttp.PreAuthResponse, browser []*http.Cookie, request map[string]string, token string, origin identity.CommandID) {
	t.Helper()
	effects := func() (sessions, users, uses, commands int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM session_store.sessions),(SELECT count(*) FROM identity.users),(SELECT uses FROM capability_identity_one_use WHERE origin_command_id=$1),(SELECT count(*) FROM identity.commands)`, string(origin)).Scan(&sessions, &users, &uses, &commands); err != nil {
			t.Fatal(err)
		}
		return
	}
	// Preauth creation is itself a native command. Freeze effects after it, then
	// prove every callback is read-only, including prospective registration.
	foreignResponse, foreignPayload := invoke("/v1/session/preauth-issue", map[string]any{"method": "magic-link"}, nil, "")
	var foreignFlow sessionhttp.PreAuthResponse
	if foreignResponse.StatusCode != http.StatusOK || json.Unmarshal(foreignPayload, &foreignFlow) != nil || !foreignFlow.Issued || foreignFlow.FlowID == flow.FlowID {
		t.Fatal("independent original browser flow absent")
	}
	sessions, users, uses, commands := effects()
	if uses != 0 {
		t.Fatal("delivery consumed original capability")
	}
	assert := func(wire string, id identity.PreAuthTransactionID, cookies []*http.Cookie, status int, code string) {
		t.Helper()
		command, _ := identity.NewCommandID()
		response, payload := invoke("/v1/magic-link/consume", map[string]string{"commandID": string(command), "preAuthID": string(id), "callbackURL": request["callbackURL"], "token": wire}, cookies, "")
		var out magichttp.ConsumeResponse
		decodeErr := json.Unmarshal(payload, &out)
		if response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 || response.StatusCode != status || decodeErr != nil || out.Error != code || out.CommitOutcome != "none" || out.SignedIn || out.SessionID != "" || out.ChallengeRequired || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" || response.Header.Get("X-MFA-Token") != "" || response.Header.Get("Retry-After") != "" {
			t.Fatal("expired callback did not retain closed credential-free HTTPS outcome", response.StatusCode, out.Error, "expected", status, code)
		}
		afterSessions, afterUsers, afterUses, afterCommands := effects()
		if afterSessions != sessions || afterUsers != users || afterUses != uses || afterCommands != commands {
			t.Fatal("expiry or denial mutated capability/account/session/command effects")
		}
	}
	signature := strings.LastIndexByte(token, '.') + 1
	if signature <= 0 || signature >= len(token) {
		t.Fatal("original token has no signature framing")
	}
	changed := byte('A')
	if token[signature] == changed {
		changed = 'B'
	}
	invalid := token[:signature] + string(changed) + token[signature+1:]
	assert(invalid, flow.FlowID, browser, http.StatusForbidden, "denied")
	fixture.invalid = true
	timer := time.NewTimer(config.MagicLink.Request.Lifetime + 100*time.Millisecond)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-ctx.Done():
		t.Fatal("real original expiry wait cancelled")
	}
	owner, err := features.MagicLinkConsume()
	if err != nil {
		t.Fatal(err)
	}
	flowCookie := func(cookies []*http.Cookie) bearerauth.BearerCredential {
		t.Helper()
		for _, cookie := range cookies {
			if cookie.Name == "__Host-identity_flow" {
				return bearerauth.NewBearerCredential(cookie.Value)
			}
		}
		t.Fatal("original browser flow cookie absent")
		return bearerauth.BearerCredential{}
	}
	for _, binding := range []string{"original", "invalid-signature", "foreign-cookie", "foreign-callback", "foreign-resource"} {
		command, _ := identity.NewCommandID()
		wire := token
		if binding == "invalid-signature" {
			wire = invalid
		}
		proof, err := capability.ParseProof(wire, config.MagicLink.Request.Issuer.Crypto.Limits)
		if err != nil {
			t.Fatal(err)
		}
		native := magiclink.ConsumeRequest{TenantID: otpTenant, CommandID: command, PreAuthID: flow.FlowID, Token: proof, Cookie: flowCookie(browser), Origin: config.MagicLink.Request.Origins[0], Callback: request["callbackURL"], Network: "127.0.0.1", Caller: authorization.DecisionContext{PolicyRevision: config.HTTPMagicLink.PolicyRevision, Request: authorization.Request{Tenant: authorization.TenantID(otpTenant), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(config.HTTPMagicLink.ActorID)}, Action: "identity.magic-link.consume", Resource: authorization.Resource{Type: "identity.anonymous-flow", ID: authorization.ResourceID(flow.FlowID)}}}}
		switch binding {
		case "foreign-cookie":
			native.Cookie = flowCookie(foreignResponse.Cookies())
		case "foreign-callback":
			native.Callback += "/foreign"
		case "foreign-resource":
			native.Caller.Request.Resource.ID = authorization.ResourceID(foreignFlow.FlowID)
		}
		user, challenge, lifetime, sourceErr := owner.ConsumeRateSource(ctx, native)
		result, consumeErr := owner.Consume(ctx, native)
		_ = proof.Transfer(context.Background(), func(context.Context, []byte) error { return nil })
		var expired magiclink.ExpiredError
		var forbidden identity.ForbiddenError
		if binding == "original" {
			if !errors.As(sourceErr, &expired) || !errors.As(consumeErr, &expired) {
				t.Fatal("native original expiry lost typed classification")
			}
		} else if !errors.As(sourceErr, &forbidden) || !errors.As(consumeErr, &forbidden) {
			t.Fatal("foreign native binding exposed expiry", binding)
		}
		if user != "" || challenge != "" || lifetime != 0 || !reflect.DeepEqual(result, magiclink.ConsumeResult{}) {
			t.Fatal("native expiry/denial exposed rate metadata or credentials")
		}
		afterSessions, afterUsers, afterUses, afterCommands := effects()
		if afterSessions != sessions || afterUsers != users || afterUses != uses || afterCommands != commands {
			t.Fatal("native expiry/denial entered durable preparation")
		}
	}
	assert(token, flow.FlowID, foreignResponse.Cookies(), http.StatusForbidden, "denied")
	assert(token, foreignFlow.FlowID, foreignResponse.Cookies(), http.StatusForbidden, "denied")
	fixture.foreign = true
	assert(token, flow.FlowID, browser, http.StatusGone, "expired")
	fixture.expired = true
	// A newer original request supersedes this expired envelope. Supersession
	// must deny, not turn retained expired provenance into public eligibility.
	next, _ := identity.NewCommandID()
	request["commandID"] = string(next)
	response, payload := invoke("/v1/magic-link/request", request, browser, "reference-magic-expiry-resend")
	var accepted magichttp.RequestResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &accepted) != nil || !accepted.Accepted || accepted.CommitOutcome != "committed" {
		t.Fatal("native expiry replacement request failed", response.StatusCode)
	}
	// Freeze the legitimate resend's writes separately from the denied callback.
	sessions, users, uses, commands = effects()
	assert(token, flow.FlowID, browser, http.StatusForbidden, "denied")
	fixture.superseded = true
}
