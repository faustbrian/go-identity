//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	otphttp "github.com/faustbrian/go-identity/http/otp"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/otp"
	"github.com/faustbrian/go-identity/reference"
)

// The whole Reference graph runs with application hooks selected on password
// signup and email OTP send. Every request below is real HTTPS into the
// composed graph over PostgreSQL.
func TestReferencePostgresOperationHooksHTTPS(t *testing.T) {
	fixture := &referenceOperationHooksFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailSignin: "browser", operationHooks: fixture})
	if !fixture.configured || !fixture.signupProved || !fixture.sendProved {
		t.Fatal("operation hooks proof skipped a selected operation")
	}
}

const referenceHookMaximum = time.Second

// referenceOperationHooksFixture is the application hook. Every After returns
// an error, so every 2xx below also proves an observer failure cannot change
// a committed response.
type referenceOperationHooksFixture struct {
	t                                    *testing.T
	configured, signupProved, sendProved bool
	reject                               atomic.Bool
	mu                                   sync.Mutex
	before                               map[string]int
	after                                []identity.AfterHookInput
}

func (h *referenceOperationHooksFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if h.configured || c.PasswordSignup == nil || c.OTP == nil || c.HTTPEmailSignin == nil {
		t.Fatal("operation hooks need the genuine signup and email signin graph")
	}
	h.t, h.before = t, make(map[string]int)
	runner, err := identity.NewHookRunner([]identity.Hook{h}, identity.HookRunnerConfig{MaximumDuration: referenceHookMaximum, Reasons: []identity.PolicyReason{"private-operator-reason"}})
	if err != nil {
		t.Fatal(err)
	}
	c.OperationHooks = &reference.OperationHooksConfiguration{Runner: runner, Operations: []string{reference.PasswordSignupHookOperation, reference.EmailOTPSendHookOperation}}
	h.configured = true
}

// checkContext proves the scope the kernel passes and the runner's deadline
// narrowing: never later than the runner maximum from now.
func (h *referenceOperationHooksFixture) checkContext(ctx context.Context, in identity.OperationContext) {
	deadline, bounded := ctx.Deadline()
	if in.OperationID != reference.PasswordSignupHookOperation && in.OperationID != reference.EmailOTPSendHookOperation ||
		in.TenantID != otpTenant || in.ActorID == "" || in.CommandID == "" || in.CorrelationID != string(in.CommandID) ||
		in.Deadline.IsZero() || !bounded || time.Until(deadline) > referenceHookMaximum {
		h.t.Error("operation hook saw the wrong scope or an unnarrowed deadline", in.OperationID)
	}
}

func (h *referenceOperationHooksFixture) Before(ctx context.Context, in identity.BeforeHookInput) (identity.BeforeHookResult, error) {
	h.checkContext(ctx, in.Context)
	if len(in.Fields) != 0 {
		h.t.Error("operation hook received fields")
	}
	h.mu.Lock()
	h.before[in.Context.OperationID]++
	h.mu.Unlock()
	if h.reject.Load() {
		return identity.BeforeHookResult{Decision: identity.BeforeHookReject, Reasons: []identity.PolicyReason{"private-operator-reason"}}, nil
	}
	return identity.BeforeHookResult{Decision: identity.BeforeHookContinue}, nil
}

func (h *referenceOperationHooksFixture) After(ctx context.Context, in identity.AfterHookInput) error {
	h.checkContext(ctx, in.Context)
	h.mu.Lock()
	h.after = append(h.after, in)
	h.mu.Unlock()
	return errors.New("synthetic observer failure")
}

func (h *referenceOperationHooksFixture) observed(operation string) (before int, after []identity.AfterHookInput) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, in := range h.after {
		if in.Context.OperationID == operation {
			after = append(after, in)
		}
	}
	return h.before[operation], after
}

func referenceHookEffects(t *testing.T, ctx context.Context, f liveStores) int {
	t.Helper()
	var n int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings)+(SELECT count(*) FROM identity.commands)+(SELECT count(*) FROM identity.users)+(SELECT count(*) FROM otp_store.challenges)+(SELECT count(*) FROM identity.delivery_intents)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// proveSignupRejected runs one signup the hook rejects: 403 "rejected", no
// reason text, nothing written, and no After.
func (h *referenceOperationHooksFixture) proveSignupRejected(t *testing.T, ctx context.Context, f liveStores, signup func(key string) (*http.Response, []byte)) {
	t.Helper()
	effects := referenceHookEffects(t, ctx, f)
	h.reject.Store(true)
	r, p := signup("registration-hook-rejected-key")
	h.reject.Store(false)
	var out passwordhttp.SignupResponse
	if r.StatusCode != http.StatusForbidden || json.Unmarshal(p, &out) != nil || out.Error != "rejected" || out.CommandID != "" || out.CommitOutcome != "not_committed" || out.Recovery != nil || len(r.Cookies()) != 0 || bytes.Contains(p, []byte("private-operator-reason")) {
		t.Fatal("rejected signup was not a reasonless 403", r.StatusCode, out.Error)
	}
	if referenceHookEffects(t, ctx, f) != effects {
		t.Fatal("rejected signup wrote durable state")
	}
	if before, after := h.observed(reference.PasswordSignupHookOperation); before != 1 || len(after) != 0 {
		t.Fatal("rejected signup ran After or skipped Before", before, len(after))
	}
}

// proveSignupObserved runs after the journey's committed original signup and
// its keyed replay: the replay runs no Before.
func (h *referenceOperationHooksFixture) proveSignupObserved(t *testing.T, command identity.CommandID) {
	t.Helper()
	before, after := h.observed(reference.PasswordSignupHookOperation)
	if before != 2 || len(after) != 2 {
		t.Fatal("signup hooks ran the wrong number of times", before, len(after))
	}
	original, replay := after[0], after[1]
	if original.Context.CommandID != command || original.Observation.Outcome != identity.AttemptedCommitOutcomeCommitted || original.Observation.Replayed {
		t.Fatal("committed signup observation", original.Observation)
	}
	if replay.Context.CommandID != command || replay.Observation.Outcome != identity.AttemptedCommitOutcomeCommitted || !replay.Observation.Replayed {
		t.Fatal("replayed signup observation", replay.Observation)
	}
	h.signupProved = true
}

// proveSendRejected runs one anonymous email OTP send the hook rejects. It
// writes nothing, so the journey's own send below is not in a cooldown.
func (h *referenceOperationHooksFixture) proveSendRejected(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, client *http.Client, base, origin string) {
	t.Helper()
	anonymous := *client
	anonymous.Jar = nil
	invoke := func(path string, body any, cookies []*http.Cookie, key string) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		response, err := anonymous.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		if closeErr := response.Body.Close(); readErr != nil || closeErr != nil {
			t.Fatal(readErr, closeErr)
		}
		return response, payload
	}
	response, payload := invoke("/v1/session/preauth-issue", map[string]bool{"remember": false}, nil, "")
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || !flow.Issued {
		t.Fatal("anonymous browser not issued", response.StatusCode)
	}
	effects := referenceHookEffects(t, ctx, f)
	h.reject.Store(true)
	response, payload = invoke("/v1/otp/send", map[string]any{"flowID": flow.FlowID, "email": "registered@example.invalid"}, response.Cookies(), "reference-hook-rejected-send")
	h.reject.Store(false)
	var out otphttp.SendResponse
	if response.StatusCode != http.StatusForbidden || json.Unmarshal(payload, &out) != nil || out.Accepted || out.Error != "rejected" || out.CommandID != "" || out.CommitOutcome != "not_committed" || bytes.Contains(payload, []byte("private-operator-reason")) {
		t.Fatal("rejected send was not a reasonless 403", response.StatusCode, out.Error)
	}
	if referenceHookEffects(t, ctx, f) != effects {
		t.Fatal("rejected send wrote durable state")
	}
	if before, after := h.observed(reference.EmailOTPSendHookOperation); before != 1 || len(after) != 0 {
		t.Fatal("rejected send ran After or skipped Before", before, len(after))
	}
	issueFlow := func() otp.SendFlow {
		t.Helper()
		response, payload := invoke("/v1/session/preauth-issue", map[string]bool{"remember": false}, nil, "")
		var issued sessionhttp.PreAuthResponse
		if response.StatusCode != http.StatusOK || json.Unmarshal(payload, &issued) != nil || !issued.Issued {
			t.Fatal("native send browser not issued", response.StatusCode)
		}
		for _, cookie := range response.Cookies() {
			if cookie.Name == "__Host-identity_flow" {
				flow, err := otp.NewPreAuthSendFlow(identity.PreAuthTransactionID(issued.FlowID), bearer.NewBearerCredential(cookie.Value))
				if err != nil {
					t.Fatal(err)
				}
				return flow
			}
		}
		t.Fatal("native send flow cookie absent")
		return otp.SendFlow{}
	}
	h.proveNativeSend(t, ctx, f, features, issueFlow)
}

// proveNativeSend calls the native send owner directly, with no HTTP: the
// kernel runs the same hooks. A rejection is identity.HookRejectedError with
// nothing written; an accepted send is observed once as committed. It uses
// another address so the journey's own send is not in a cooldown.
func (h *referenceOperationHooksFixture) proveNativeSend(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, issueFlow func() otp.SendFlow) {
	t.Helper()
	sender, err := features.OTP()
	if err != nil {
		t.Fatal(err)
	}
	destination, err := otp.NewDestinationInput("native-hooks@example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	request := func(key string) otp.SendRequest {
		idempotency, err := identity.NewIdempotencyKey([]byte(key))
		if err != nil {
			t.Fatal(err)
		}
		return otp.SendRequest{TenantID: otpTenant, Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: "AAAAAAAAAAAAAAAAAAAAAw"}, Tenant: otpTenant, Action: "identity.otp.send", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.otp.send"}}},
			Flow: issueFlow(), Channel: otp.ChannelEmail, Destination: destination, Purpose: otp.PurposeSignin, TargetID: "login", Network: "192.0.2.9", Device: "reference-hooks-device", IdempotencyKey: idempotency}
	}
	rejectedRequest := request("native-hooks-rejected")
	effects := referenceHookEffects(t, ctx, f)
	h.reject.Store(true)
	result, err := sender.Send(ctx, rejectedRequest)
	h.reject.Store(false)
	if _, rejected := errors.AsType[identity.HookRejectedError](err); !rejected || result.CommandID != "" {
		t.Fatal("native rejected send", err, result.Outcome)
	}
	if referenceHookEffects(t, ctx, f) != effects {
		t.Fatal("native rejected send wrote durable state")
	}
	before, after := h.observed(reference.EmailOTPSendHookOperation)
	if before != 2 || len(after) != 0 {
		t.Fatal("native rejected send ran After or skipped Before", before, len(after))
	}
	sent, err := sender.Send(ctx, request("native-hooks-accepted"))
	if err != nil || sent.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("native accepted send", err, sent.Outcome)
	}
	before, after = h.observed(reference.EmailOTPSendHookOperation)
	if before != 3 || len(after) != 1 || after[0].Context.CommandID != sent.CommandID || after[0].Observation.Outcome != identity.AttemptedCommitOutcomeCommitted || after[0].Observation.Replayed {
		t.Fatal("native accepted send not observed once", before, len(after))
	}
}

// proveSendObserved runs after the journey's own committed email OTP send.
func (h *referenceOperationHooksFixture) proveSendObserved(t *testing.T) {
	t.Helper()
	before, after := h.observed(reference.EmailOTPSendHookOperation)
	committed := 0
	for _, in := range after {
		if in.Observation.Outcome == identity.AttemptedCommitOutcomeCommitted && !in.Observation.Replayed {
			committed++
		}
	}
	// The native send above and the journey's own send.
	if before < 4 || committed != 2 {
		t.Fatal("committed send not observed exactly once", before, committed, len(after))
	}
	h.sendProved = true
}
