//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	magichttp "github.com/faustbrian/go-identity/http/magiclink"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
)

// TestReferencePostgresMagicLinkEnumerationParityHTTPS proves end to end that a
// magic-link request for an unregistered address cannot be told apart from one
// for a registered address: the same neutral acceptance, the same risk
// throttling at the same point in the counted sequence with the same
// Retry-After, and the same journal shape. Only the registered address is
// delivered, and a refused request does not supersede its outstanding link.
//
// Timing is proven as decision position, Retry-After and journal phase rather
// than wall-clock latency, which host load makes meaningless.
func TestReferencePostgresMagicLinkEnumerationParityHTTPS(t *testing.T) {
	fixture := &referenceMagicLinkEnumerationFixture{}
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, magicLinkEnumeration: fixture}, false, true)
	if !fixture.proved {
		t.Fatal("selected magic-link enumeration profile was skipped")
	}
}

type referenceMagicLinkEnumerationContextKey struct{}

type referenceMagicLinkEnumerationFixture struct{ proved bool }

func referenceMagicLinkEnumeration(ctx context.Context) *referenceMagicLinkEnumerationFixture {
	fixture, _ := ctx.Value(referenceMagicLinkEnumerationContextKey{}).(*referenceMagicLinkEnumerationFixture)
	return fixture
}

// enumerationAnswer is everything a client observes, minus the per-request
// command identity.
type enumerationAnswer struct {
	status     int
	body       magichttp.RequestResponse
	retryAfter string
	cookies    int
}

type enumerationAttempt struct {
	known   bool
	answer  enumerationAnswer
	command identity.CommandID
	flow    sessionhttp.PreAuthResponse
	browser []*http.Cookie
}

func (fixture *referenceMagicLinkEnumerationFixture) prove(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, invoke func(string, any, []*http.Cookie, string) (*http.Response, []byte), receiveLink func() string, callback, registered string) {
	t.Helper()
	const absent = "absent-enumeration@example.invalid"
	deliveries := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1`, otpTenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	request := func(known bool, i int) enumerationAttempt {
		t.Helper()
		// The HTTP delivery budget is test-owned and would answer 429 before
		// native work; reset it so every refusal here is the risk policy's.
		if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
			t.Fatal("reset test-owned delivery budget", err)
		}
		r, payload := invoke("/v1/session/preauth-issue", map[string]any{"method": "magic-link"}, nil, "")
		var flow sessionhttp.PreAuthResponse
		if r.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || !flow.Issued {
			t.Fatal("enumeration browser initiation", r.StatusCode)
		}
		browser := r.Cookies()
		address := absent
		if known {
			address = registered
		}
		id, _ := identity.NewCommandID()
		body := map[string]string{"commandID": string(id), "preAuthID": string(flow.FlowID), "email": address, "intent": "signin-only", "callbackURL": callback}
		key := "reference-magic-enumeration-" + strconv.Itoa(i)
		r, payload = invoke("/v1/magic-link/request", body, browser, key)
		var ack magichttp.RequestResponse
		if json.Unmarshal(payload, &ack) != nil || strings.Contains(string(payload), address) || ack.CommandID == "" {
			t.Fatal("enumeration answer malformed, disclosed its recipient or never entered native work", r.StatusCode)
		}
		attempt := enumerationAttempt{known: known, command: ack.CommandID, flow: flow, browser: browser}
		ack.CommandID = ""
		attempt.answer = enumerationAnswer{status: r.StatusCode, body: ack, retryAfter: r.Header.Get("Retry-After"), cookies: len(r.Cookies())}
		// A same-key replay answers exactly as the original and evaluates no
		// risk again.
		replayed, replayPayload := invoke("/v1/magic-link/request", body, browser, key)
		var replay magichttp.RequestResponse
		if json.Unmarshal(replayPayload, &replay) != nil || replayed.StatusCode != r.StatusCode || replay.CommandID != attempt.command {
			t.Fatal("enumeration same-key replay changed its answer", replayed.StatusCode, r.StatusCode)
		}
		replay.CommandID = ""
		if replay != ack {
			t.Fatal("enumeration same-key replay changed its body")
		}
		return attempt
	}
	journal := func(command identity.CommandID) (string, string, bool) {
		t.Helper()
		id, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal("enumeration command identity", err)
		}
		var state, class string
		var started bool
		if err := f.pool.Raw().QueryRow(ctx, `SELECT state::text,COALESCE(terminal_class,''),preparation_started_generation IS NOT NULL FROM identity.commands WHERE tenant_id=$1 AND command_id=$2 AND purpose='identity.magic-link.request'`, otpTenant, id).Scan(&state, &class, &started); err != nil {
			t.Fatal("enumeration journal", err)
		}
		return state, class, started
	}

	// Alternate registered and absent requests until the counted risk policy
	// throttles both. Every counter the request profile keys besides the
	// identifier is shared, so the decision may depend only on the position
	// in this sequence, never on whether the address has an account.
	before := deliveries()
	var attempts []enumerationAttempt
	refused := map[bool]int{}
	for i := 0; refused[true] < 2 || refused[false] < 2; i++ {
		if i == 40 {
			t.Fatal("the counted risk policy never throttled magic-link requests", refused)
		}
		attempt := request(i%2 == 0, i)
		if attempt.answer.status != http.StatusOK {
			refused[attempt.known]++
		}
		attempts = append(attempts, attempt)
	}
	var accepted, refusal *enumerationAnswer
	var lastKnown *enumerationAttempt
	knownAccepted := 0
	for i := range attempts {
		a := &attempts[i]
		state, class, started := journal(a.command)
		if a.answer.status == http.StatusOK {
			if refusal != nil {
				t.Fatal("a request was accepted after the sequence was throttled", i, a.known)
			}
			if a.answer.cookies != 0 || a.answer.retryAfter != "" || !a.answer.body.Accepted || a.answer.body.CommitOutcome != "committed" || state != "committed" {
				t.Fatal("neutral magic-link acceptance was not a committed credential-free acknowledgement", i, a.known, state)
			}
			if accepted == nil {
				accepted = &a.answer
			} else if *accepted != a.answer {
				t.Fatal("registered and absent acceptances answered differently", i, a.known)
			}
			if a.known {
				knownAccepted++
				lastKnown = a
			}
			continue
		}
		if a.answer.status != http.StatusTooManyRequests || a.answer.cookies != 0 || a.answer.body.Accepted || a.answer.body.Error != "rate_limited" || a.answer.body.CommitOutcome != "not_committed" || state != "aborted" || class != "denied" || started {
			t.Fatal("risk throttling was not a journaled effect-free refusal", i, a.known, a.answer.status, a.answer.body.Error, state, class, started)
		}
		wait, err := strconv.Atoi(a.answer.retryAfter)
		if err != nil || wait < 1 || wait > 3600 {
			t.Fatal("risk throttling lost its bounded Retry-After", a.answer.retryAfter)
		}
		if refusal == nil {
			refusal = &a.answer
			continue
		}
		// Retry-After counts down within one window; one second of drift
		// between consecutive requests is the only allowed difference.
		previous, _ := strconv.Atoi(refusal.retryAfter)
		other, same := a.answer, *refusal
		other.retryAfter, same.retryAfter = "", ""
		if other != same || wait > previous || previous-wait > 1 {
			t.Fatal("registered and absent risk refusals answered differently", i, a.known, a.answer.retryAfter, refusal.retryAfter)
		}
		refusal = &a.answer
	}
	if accepted == nil || lastKnown == nil || refusal == nil {
		t.Fatal("the sequence did not exercise both acceptance and refusal", knownAccepted)
	}
	// Absent mailboxes receive nothing and refusals deliver nothing.
	if got := deliveries() - before; got != knownAccepted {
		t.Fatal("magic-link enumeration delivered for an absent address or a refusal", got, knownAccepted)
	}
	var token string
	for range knownAccepted {
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal("enumeration delivery", err)
		}
		u, err := url.Parse(receiveLink())
		if err != nil || !strings.HasPrefix(u.Fragment, "token=") {
			t.Fatal("enumeration link custody")
		}
		token = strings.TrimPrefix(u.Fragment, "token=")
	}
	// The registered address's throttled requests came after its last
	// accepted one and must not have superseded that link.
	consumeID, _ := identity.NewCommandID()
	r, payload := invoke("/v1/magic-link/consume", map[string]string{"commandID": string(consumeID), "preAuthID": string(lastKnown.flow.FlowID), "token": token, "callbackURL": callback}, lastKnown.browser, "")
	var signed magichttp.ConsumeResponse
	if r.StatusCode != http.StatusOK || json.Unmarshal(payload, &signed) != nil || !signed.SignedIn || signed.SessionID == "" {
		t.Fatal("a refused magic-link request superseded the outstanding link", r.StatusCode, signed.Error)
	}
	t.Logf("enumeration sequence: %d requests, %d registered accepted, first refusal at a shared position, Retry-After %ss", len(attempts), knownAccepted, refusal.retryAfter)
	fixture.proved = true
}
