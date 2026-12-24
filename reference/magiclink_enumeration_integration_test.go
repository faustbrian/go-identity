//go:build integration

package reference_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	magichttp "github.com/faustbrian/go-identity/http/magiclink"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/jackc/pgx/v5"
)

// TestReferencePostgresMagicLinkEnumerationParityHTTPS proves end to end that a
// magic-link request for an unregistered address cannot be told apart from one
// for a registered address: the same raw answer and headers for acceptance,
// risk throttling and the HTTP delivery budget, each at the same position for
// both addresses, the same journal tuple, and identically charged identifier
// counters. Only the registered address is delivered, and a refused request
// does not supersede its outstanding link.
//
// Timing is proven as decision position, Retry-After and journal phase rather
// than wall-clock latency, which host load makes meaningless. The fixture risk
// policy only throttles, so a risk deny is not covered here.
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

// enumerationAnswer is everything a client observes except the per-request
// command identity, the Date header and the counting-down Retry-After.
type enumerationAnswer struct {
	status           int
	payload, headers string
	retryAfter       int
	native           bool
	body             magichttp.RequestResponse
}

// enumerationJournal is the request's journal tuple.
type enumerationJournal struct {
	state, class, purpose string
	started               bool
}

type enumerationAttempt struct {
	known   bool
	answer  enumerationAnswer
	command identity.CommandID
	flow    sessionhttp.PreAuthResponse
	browser []*http.Cookie
}

type enumerationCounter struct {
	value            int64
	window           int64
	started, expires string
}

func enumerationObserve(t *testing.T, r *http.Response, payload []byte, address string) (enumerationAnswer, identity.CommandID) {
	t.Helper()
	var wire map[string]any
	var ack magichttp.RequestResponse
	if json.Unmarshal(payload, &wire) != nil || json.Unmarshal(payload, &ack) != nil || strings.Contains(string(payload), address) || len(r.Cookies()) != 0 {
		t.Fatal("enumeration answer malformed, disclosed its recipient or set a cookie", r.StatusCode)
	}
	delete(wire, "commandID")
	canonical, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	header := r.Header.Clone()
	header.Del("Date")
	header.Del("Retry-After")
	var fields []string
	for _, name := range slices.Sorted(maps.Keys(header)) {
		fields = append(fields, fmt.Sprintf("%s=%q", name, header.Values(name)))
	}
	command := ack.CommandID
	ack.CommandID = ""
	answer := enumerationAnswer{status: r.StatusCode, payload: string(canonical), headers: strings.Join(fields, ";"), native: command != "", body: ack}
	if value := r.Header.Get("Retry-After"); value != "" {
		wait, err := strconv.Atoi(value)
		if err != nil || wait < 1 || wait > 3600 {
			t.Fatal("enumeration refusal lost its bounded Retry-After", value)
		}
		answer.retryAfter = wait
	}
	return answer, command
}

// sameEnumerationAnswer allows only the one second Retry-After may count down
// between consecutive requests.
func sameEnumerationAnswer(a, b enumerationAnswer) bool {
	drift := a.retryAfter - b.retryAfter
	a.retryAfter, b.retryAfter = 0, 0
	return a == b && drift >= -1 && drift <= 1
}

func (fixture *referenceMagicLinkEnumerationFixture) prove(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, invoke func(string, any, []*http.Cookie, string) (*http.Response, []byte), receiveLink func() string, callback, registered string) {
	t.Helper()
	const absent = "absent-enumeration@example.invalid"
	addressOf := func(known bool) string {
		if known {
			return registered
		}
		return absent
	}
	deliveries := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1`, otpTenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	resetBudget := func() {
		t.Helper()
		if _, err := f.pool.Raw().Exec(ctx, `DELETE FROM public.rate_limit_states`); err != nil {
			t.Fatal("reset test-owned delivery budget", err)
		}
	}
	browserFor := func() (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		r, payload := invoke("/v1/session/preauth-issue", map[string]any{"method": "magic-link"}, nil, "")
		var flow sessionhttp.PreAuthResponse
		if r.StatusCode != http.StatusOK || json.Unmarshal(payload, &flow) != nil || !flow.Issued {
			t.Fatal("enumeration browser initiation", r.StatusCode)
		}
		return flow, r.Cookies()
	}
	send := func(known bool, key string, flow sessionhttp.PreAuthResponse, browser []*http.Cookie, replay bool) enumerationAttempt {
		t.Helper()
		id, _ := identity.NewCommandID()
		body := map[string]string{"commandID": string(id), "preAuthID": string(flow.FlowID), "email": addressOf(known), "intent": "signin-only", "callbackURL": callback}
		r, payload := invoke("/v1/magic-link/request", body, browser, key)
		answer, command := enumerationObserve(t, r, payload, addressOf(known))
		attempt := enumerationAttempt{known: known, answer: answer, command: command, flow: flow, browser: browser}
		if replay {
			// A same-key replay answers exactly as the original.
			again, againPayload := invoke("/v1/magic-link/request", body, browser, key)
			replayed, replayCommand := enumerationObserve(t, again, againPayload, addressOf(known))
			if replayCommand != command || !sameEnumerationAnswer(replayed, answer) {
				t.Fatal("enumeration same-key replay changed its answer", again.StatusCode, r.StatusCode)
			}
		}
		return attempt
	}
	journal := func(command identity.CommandID) enumerationJournal {
		t.Helper()
		id, err := base64.RawURLEncoding.DecodeString(string(command))
		if err != nil {
			t.Fatal("enumeration command identity", err)
		}
		var out enumerationJournal
		if err := f.pool.Raw().QueryRow(ctx, `SELECT state::text,COALESCE(terminal_class,''),purpose,preparation_started_generation IS NOT NULL FROM identity.commands WHERE tenant_id=$1 AND command_id=$2`, otpTenant, id).Scan(&out.state, &out.class, &out.purpose, &out.started); err != nil {
			t.Fatal("enumeration journal", err)
		}
		return out
	}
	// The graph selects the durable counted risk store from the fixture's
	// velocity configuration (selectDurableReferenceAdmission).
	selected := f.config
	if selected.DurableAdmission == nil {
		selectDurableReferenceAdmission(&selected)
	}
	admission := selected.DurableAdmission
	if admission == nil || admission.Schema == "" || admission.Namespace == "" {
		t.Fatal("enumeration profile lacks its durable counted risk store")
	}
	identifierCounters := func() map[string]enumerationCounter {
		t.Helper()
		rows, err := f.pool.Raw().Query(ctx, `SELECT root_key,value::bigint,window_us,started_at::text,expires_at::text FROM `+pgx.Identifier{admission.Schema, "durable_counter_windows"}.Sanitize()+` WHERE namespace=$1 AND tenant_id=$2 AND operation='identity.magic-link.request' AND dimension='canonical_identifier_digest'`, admission.Namespace, otpTenant)
		if err != nil {
			t.Fatal("enumeration identifier counters", err)
		}
		defer rows.Close()
		out := map[string]enumerationCounter{}
		for rows.Next() {
			var key string
			var c enumerationCounter
			if err := rows.Scan(&key, &c.value, &c.window, &c.started, &c.expires); err != nil {
				t.Fatal(err)
			}
			out[key] = c
		}
		if rows.Err() != nil {
			t.Fatal(rows.Err())
		}
		return out
	}

	// Phase 1: alternate registered and absent requests, each from a fresh
	// browser and with a fresh HTTP budget, until the counted risk policy
	// throttles both equally often.
	before, countersBefore := deliveries(), identifierCounters()
	var attempts []enumerationAttempt
	refused := map[bool]int{}
	for i := 0; refused[true] < 2 || refused[false] < 2 || len(attempts)%2 != 0; i++ {
		if i == 40 {
			t.Fatal("the counted risk policy never throttled magic-link requests", refused)
		}
		resetBudget()
		flow, browser := browserFor()
		attempt := send(i%2 == 0, "reference-magic-enumeration-"+strconv.Itoa(i), flow, browser, true)
		if !attempt.answer.native {
			t.Fatal("a reset HTTP budget refused before native work", i, attempt.answer.status)
		}
		if attempt.answer.status != http.StatusOK {
			refused[attempt.known]++
		}
		attempts = append(attempts, attempt)
	}
	var accepted, refusal *enumerationAnswer
	tuples := map[int]map[bool]enumerationJournal{}
	var lastKnown *enumerationAttempt
	knownAccepted, firstRefusal := 0, -1
	for i := range attempts {
		a := &attempts[i]
		tuple := journal(a.command)
		if seen, ok := tuples[a.answer.status][!a.known]; ok && seen != tuple {
			t.Fatal("registered and absent journals differ for the same answer", i, seen, tuple)
		}
		if tuples[a.answer.status] == nil {
			tuples[a.answer.status] = map[bool]enumerationJournal{}
		}
		tuples[a.answer.status][a.known] = tuple
		if a.answer.status == http.StatusOK {
			if refusal != nil {
				t.Fatal("a request was accepted after the sequence was throttled", i, a.known)
			}
			if a.answer.retryAfter != 0 || !a.answer.body.Accepted || a.answer.body.CommitOutcome != "committed" || tuple.state != "committed" || tuple.purpose != "identity.magic-link.request" || tuple.class == "denied" {
				t.Fatal("neutral magic-link acceptance was not a committed acknowledgement", i, a.known, tuple)
			}
			if accepted == nil {
				accepted = &a.answer
			} else if !sameEnumerationAnswer(*accepted, a.answer) {
				t.Fatal("registered and absent acceptances answered differently", i, a.known, a.answer.payload, accepted.payload, a.answer.headers, accepted.headers)
			}
			if a.known {
				knownAccepted++
				lastKnown = a
			}
			continue
		}
		if a.answer.status != http.StatusTooManyRequests || a.answer.retryAfter == 0 || a.answer.body.Accepted || a.answer.body.Error != "rate_limited" || a.answer.body.CommitOutcome != "not_committed" || tuple != (enumerationJournal{state: "aborted", class: "denied", purpose: "identity.magic-link.request"}) {
			t.Fatal("risk throttling was not a journaled effect-free refusal", i, a.known, a.answer.status, a.answer.body.Error, tuple)
		}
		if refusal == nil {
			refusal, firstRefusal = &a.answer, i
		} else if !sameEnumerationAnswer(*refusal, a.answer) || a.answer.retryAfter > refusal.retryAfter {
			t.Fatal("registered and absent risk refusals answered differently", i, a.known, a.answer.payload, refusal.payload, a.answer.headers, refusal.headers)
		}
		refusal = &a.answer
	}
	if accepted == nil || lastKnown == nil || refusal == nil {
		t.Fatal("the sequence did not exercise both acceptance and refusal", knownAccepted)
	}
	// Both identifier counters were charged once per request, in the same
	// window shape: the identifier dimension treats an absent address exactly
	// like a registered one.
	countersAfter := identifierCounters()
	var knownCounter, absentCounter *enumerationCounter
	var knownDelta, absentDelta int64
	for key, after := range countersAfter {
		prior, existed := countersBefore[key]
		switch {
		case existed && prior == after:
		case existed && knownCounter == nil && prior.window == after.window && prior.started == after.started:
			knownCounter, knownDelta = &after, after.value-prior.value
		case !existed && absentCounter == nil:
			absentCounter, absentDelta = &after, after.value
		default:
			t.Fatal("enumeration charged an unexpected identifier counter", key)
		}
	}
	perAddress := int64(len(attempts) / 2)
	if knownCounter == nil || absentCounter == nil || knownDelta != perAddress || absentDelta != perAddress || knownCounter.window != absentCounter.window {
		t.Fatal("registered and absent identifier counters were charged differently", knownDelta, absentDelta, perAddress, knownCounter, absentCounter)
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
	// accepted one and must not have superseded that link: the last delivered
	// link is lastKnown's own grant, and consuming it spends exactly that one.
	consumeID, _ := identity.NewCommandID()
	r, payload := invoke("/v1/magic-link/consume", map[string]string{"commandID": string(consumeID), "preAuthID": string(lastKnown.flow.FlowID), "token": token, "callbackURL": callback}, lastKnown.browser, "")
	var signed magichttp.ConsumeResponse
	if r.StatusCode != http.StatusOK || json.Unmarshal(payload, &signed) != nil || !signed.SignedIn || signed.SessionID == "" {
		t.Fatal("a refused magic-link request superseded the outstanding link", r.StatusCode, signed.Error)
	}
	var uses int
	var superseded *string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT uses,superseded_by_command_id FROM public.capability_identity_one_use WHERE tenant_id=$2 AND origin_command_id=$1`, string(lastKnown.command), otpTenant).Scan(&uses, &superseded); err != nil || uses != 1 || superseded != nil {
		t.Fatal("the consumed link was not the last accepted registered request's grant", err, uses, superseded)
	}

	// Phase 2: one fresh HTTP budget and no resets. The delivery budget must
	// refuse both addresses before native work at the same per-address
	// position, with the same answer.
	knownFlow, knownBrowser := browserFor()
	absentFlow, absentBrowser := browserFor()
	resetBudget()
	transport := map[bool]int{}
	var limited *enumerationAnswer
	sent := map[bool]int{}
	for i := 0; transport[true] == 0 || transport[false] == 0; i++ {
		if i == 40 {
			t.Fatal("the HTTP delivery budget never refused magic-link requests", transport)
		}
		known := i%2 == 0
		flow, browser := absentFlow, absentBrowser
		if known {
			flow, browser = knownFlow, knownBrowser
		}
		sent[known]++
		a := send(known, "reference-magic-enumeration-budget-"+strconv.Itoa(i), flow, browser, false)
		if a.answer.native {
			continue
		}
		if a.answer.status != http.StatusTooManyRequests || a.answer.retryAfter == 0 || a.answer.body.Error != "rate_limited" {
			t.Fatal("the HTTP delivery budget refusal lost its transport classification", i, a.answer.status, a.answer.body.Error)
		}
		if transport[known] == 0 {
			transport[known] = sent[known]
		}
		if limited == nil {
			limited = &a.answer
		} else if !sameEnumerationAnswer(*limited, a.answer) {
			t.Fatal("registered and absent HTTP budget refusals answered differently", i, known, a.answer.payload, limited.payload, a.answer.headers, limited.headers)
		}
	}
	if transport[true] != transport[false] {
		t.Fatal("the HTTP delivery budget refused registered and absent addresses at different positions", transport)
	}
	resetBudget()
	t.Logf("enumeration: %d risk-counted requests, first risk refusal at %d, Retry-After %ds; HTTP budget refused each address at its request %d", len(attempts), firstRefusal, refusal.retryAfter, transport[true])
	fixture.proved = true
}
