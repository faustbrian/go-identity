//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-capability/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/delivery"
	"github.com/faustbrian/go-identity/email"
	emailhttp "github.com/faustbrian/go-identity/http/email"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/password"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	primitive "github.com/faustbrian/go-password/v2"
)

const (
	emailCurrentAddressHTTPMode = "current-address-http"
	emailCurrentAddressOld      = "registered@example.invalid"
	emailCurrentAddressNew      = "current-new@example.invalid"
)

// The actual graph owns signup, signin, proof, keyed mapping, counters,
// issuance, delivery, lifecycle and session effects. Only the external sender
// seam is observed. The starting address is genuinely registered and verified;
// its primary flag is explicit starting fixture data, as in the native proof.
func TestReferencePostgresEmailCurrentAddressHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailManagementChange: true, emailChangeCase: emailCurrentAddressHTTPMode})
}

// The independent expiry graph configures a two-second challenge lifetime and
// continues only after it has passed; nothing may attach.
func TestReferencePostgresEmailCurrentAddressExpiredHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, emailManagementChange: true, emailChangeCase: emailCurrentAddressHTTPMode + "-expired"})
}

func configureReferenceEmailCurrentAddress(t *testing.T, c *reference.StoreConfiguration, origin, mode string) {
	t.Helper()
	if c.Email == nil || c.Email.Change == nil || c.Email.Change.Keyed == nil || c.HTTPRegistrationVerification == nil {
		t.Fatal("current-address selection requires the keyed change graph")
	}
	selected := *c.Email.Change
	profile := *selected.Native.Change
	profile.CurrentAddress = email.RequirePrimaryAddress
	selected.Native.Change, selected.Native.ResendInterval = &profile, 0
	if mode == emailCurrentAddressHTTPMode+"-expired" {
		selected.Native.Lifetime = 2 * time.Second
	}
	e := *c.Email
	e.Change = &selected
	e.CurrentAddress = &reference.EmailCurrentAddressConfiguration{Endpoint: origin + "/email/current-address", TemplateID: "email-current-address", TemplateVersion: 1}
	c.Email = &e
	c.Delivery.Templates = append(c.Delivery.Templates, delivery.Template{ID: "email-current-address", Version: 1, Channel: delivery.ChannelEmail, Locale: "en", Body: "{{.link}}", ContentType: "text/plain", RequiredVariables: []string{"link"}, VariableSchema: []delivery.VariableSchema{{Name: "link", Kind: "url", Sensitive: true}}, AllowedOrigins: []string{origin}, MaxRenderedBytes: 4096})
	c.HTTPEmailRequests = &reference.HTTPEmailRequestsConfiguration{CurrentAddressChange: true, ChangeConfirm: true, Origin: origin, ActorID: c.HTTPRegistrationVerification.ActorID, PolicyRevision: c.HTTPRegistrationVerification.PolicyRevision}
}

type currentAddressBrowser struct {
	host    string
	t       *testing.T
	ctx     context.Context
	client  *http.Client
	base    string
	origin  string
	cookies []*http.Cookie
	csrf    string
}

func (b currentAddressBrowser) post(key string, body map[string]string, mutate func(*http.Request)) (int, emailhttp.RequestResponse) {
	b.t.Helper()
	wire, err := json.Marshal(body)
	if err != nil {
		b.t.Fatal(err)
	}
	r, err := http.NewRequestWithContext(b.ctx, http.MethodPost, b.base+"/v1/email/change-request", bytes.NewReader(wire))
	if err != nil {
		b.t.Fatal(err)
	}
	if b.host != "" {
		r.Host = b.host
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", b.origin)
	r.Header.Set("X-CSRF-Token", b.csrf)
	r.Header.Set("Idempotency-Key", key)
	for _, cookie := range b.cookies {
		r.AddCookie(cookie)
	}
	if mutate != nil {
		mutate(r)
	}
	response, err := b.client.Do(r)
	if err != nil {
		b.t.Fatal("current-address HTTPS request", err)
	}
	payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
	closeErr := response.Body.Close()
	var out emailhttp.RequestResponse
	decoded := json.Unmarshal(payload, &out) == nil
	// Shared origin admission answers with its fixed text/plain denial.
	plain := response.StatusCode == 403 && bytes.Equal(payload, []byte("identity.http.origin_denied\n"))
	if readErr != nil || closeErr != nil || len(payload) > 16384 || !decoded && !plain || len(response.Cookies()) != 0 || response.Header.Get("Location") != "" || bytes.Contains(payload, []byte(b.csrf)) || bytes.Contains(payload, []byte("@")) || body["token"] != "" && bytes.Contains(payload, []byte(body["token"])) {
		b.t.Fatal("current-address transport disclosed custody or authority", response.StatusCode)
	}
	if response.StatusCode == 202 && response.Header.Get("Cache-Control") != "no-store" {
		b.t.Fatal("current-address result is cacheable")
	}
	clear(payload)
	clear(wire)
	return response.StatusCode, out
}

func proveReferenceEmailCurrentAddressHTTPS(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, messages <-chan string, deliveries <-chan emailChangeDelivery, notices <-chan string, client *http.Client, base, origin string, user identity.UserID, cookies []*http.Cookie, csrf string, fresh func(...string) ([]*http.Cookie, string), readSession func([]*http.Cookie) bool) {
	t.Helper()
	if !readSession(cookies) {
		t.Fatal("genuine source session unavailable")
	}
	// Starting state: the genuinely registered and verified address is the
	// primary. No tested proof, candidate, delivery or session effect is seeded.
	tag, err := f.pool.Raw().Exec(ctx, `UPDATE identity.identifiers SET is_primary=true WHERE tenant_id=$1 AND user_id=$2 AND canonical_value=$3 AND verified`, otpTenant, string(user), emailCurrentAddressOld)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatal("verified starting address unavailable", err)
	}
	var oldID string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT identifier_id FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND canonical_value=$3`, otpTenant, string(user), emailCurrentAddressOld).Scan(&oldID); err != nil {
		t.Fatal(err)
	}
	proofOwner, err := features.CookiePasswordVerification()
	if err != nil {
		t.Fatal(err)
	}
	proofs := 0
	proofAs := func(tenant identity.TenantID, user identity.UserID, cookies []*http.Cookie, csrfWire string) string {
		t.Helper()
		proofs++
		secret, err := primitive.NewSecret([]byte("synthetic-registration-password"))
		if err != nil {
			t.Fatal(err)
		}
		defer secret.Destroy()
		token, err := session.ParseCSRFToken(csrfWire)
		if err != nil {
			t.Fatal(err)
		}
		caller := authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: authorization.TenantID(tenant), Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: "identity.password.verify", Resource: authorization.Resource{Type: "identity.request-admission", ID: "identity.password.verify"}}}
		proof, err := proofOwner.Verify(ctx, password.CookieVerificationRequest{Request: password.VerificationRequest{TenantID: tenant, Session: auth.NewBearerCredential(cookies[0].Value), Password: secret, Target: password.VerificationTarget{Purpose: "identity.password.verify", Action: "identity.email.change-request", Audience: "reference-managed-email"}, Caller: caller, Network: "127.0.0.1", Device: "managed-consumer"}, CSRFToken: token})
		if err != nil {
			t.Fatal("fresh cookie-bound password proof", proofs, err)
		}
		return string(proof.Proof.Proof.ID)
	}
	proofFor := func(cookies []*http.Cookie, csrfWire string) string {
		t.Helper()
		return proofAs(otpTenant, user, cookies, csrfWire)
	}
	browser := currentAddressBrowser{t: t, ctx: ctx, client: client, base: base, origin: origin, cookies: cookies, csrf: csrf}
	candidateAbsent := func() {
		t.Helper()
		var count int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND canonical_value=$3`, otpTenant, string(user), emailCurrentAddressNew).Scan(&count); err != nil || count != 0 {
			t.Fatal("candidate attached before old-address confirmation", count, err)
		}
	}
	deliver := func(recipient string) string {
		t.Helper()
		if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
			t.Fatal(err)
		}
		var link string
		select {
		case observed := <-deliveries:
			if observed.recipient != recipient {
				t.Fatal("challenge delivered to another mailbox")
			}
			link = observed.body
		case <-ctx.Done():
			t.Fatal("challenge delivery missing")
		}
		select {
		case <-messages:
		case <-ctx.Done():
			t.Fatal("sender observation missing")
		}
		return link
	}
	// Earlier signup messages were consumed through messages; drain only the
	// parallel sender observations, never queued delivery effects.
	drainCurrentAddressDeliveries(deliveries)
	start := map[string]string{"proofID": proofFor(cookies, csrf), "newAddress": emailCurrentAddressNew, "callback": origin + "/login"}
	// Origin and synchronizer denials are transport-only: no proof is spent.
	if status, out := browser.post("current-start", start, func(r *http.Request) { r.Header.Set("Origin", "https://foreign.example") }); status != 403 || out.Queued {
		t.Fatal("foreign Origin admitted current-address request", status)
	}
	if status, out := browser.post("current-start", start, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); status != 403 || out.Queued {
		t.Fatal("missing CSRF admitted current-address request", status)
	}
	// Lost acknowledgement: the mapping commits but the original's command
	// claim cannot reach the journal. The matching retry must run it once.
	loseCurrentAddressAcknowledgement(t, ctx, f, user, "current-start", func() {
		if status, out := browser.post("current-start", start, nil); status == 202 || out.Queued || out.CandidateID != "" {
			t.Fatal("abandoned current-address request reported success", status)
		}
	})
	candidateAbsent()
	status, challenge := browser.post("current-start", start, nil)
	if status != 202 || !challenge.Queued || challenge.ProofRequired != "current_address" || challenge.CandidateID == "" || challenge.CommandID == "" {
		t.Fatal("old-address challenge not committed", status, challenge.Error)
	}
	if status, replay := browser.post("current-start", start, nil); status != 202 || replay != challenge {
		t.Fatal("keyed request retry did not return the original result", status, replay.Error)
	}
	candidateAbsent()
	command, err := base64.RawURLEncoding.Strict().DecodeString(string(challenge.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var messagesForCommand int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND command_id=$2`, otpTenant, command).Scan(&messagesForCommand); err != nil || messagesForCommand != 1 {
		t.Fatal("old-address challenge has no exactly-once delivery", messagesForCommand, err)
	}
	body := deliver(emailCurrentAddressOld)
	link, err := url.Parse(body)
	if err != nil || link.Path != "/email/current-address" || link.Query().Get("token") == "" {
		t.Fatal("old-address link malformed", err, link.Scheme, link.Host, link.Path, link.Query().Has("token"), len(body))
	}
	oldToken := link.Query().Get("token")
	if c.Email.Change.Native.Lifetime < time.Minute {
		// Expiry profile: the delivered challenge outlives no configured lifetime.
		time.Sleep(c.Email.Change.Native.Lifetime + time.Second)
		if status, out := browser.post("current-expired", map[string]string{"proofID": proofFor(cookies, csrf), "token": oldToken, "candidateID": string(challenge.CandidateID)}, nil); status != 403 && status != 409 || out.Queued {
			t.Fatal("expired old-address challenge continued", status)
		}
		candidateAbsent()
		return
	}
	continuation := map[string]string{"proofID": proofFor(cookies, csrf), "token": oldToken, "candidateID": string(challenge.CandidateID)}
	other, _ := identity.NewCommandID()
	wrong := map[string]string{"proofID": continuation["proofID"], "token": oldToken, "candidateID": string(other)}
	if status, out := browser.post("current-wrong-candidate", wrong, nil); status != 403 && status != 409 || out.Queued {
		t.Fatal("old proof continued another candidate", status)
	}
	candidateAbsent()
	// Another tenant cannot borrow this graph's owner or the original token.
	owner, err := features.EmailCurrentAddressChange()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := capability.ParseProof(oldToken, capability.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	foreignKey, _ := identity.NewIdempotencyKey([]byte("current-foreign"))
	if out, err := owner.CurrentAddressChangeConfirm(ctx, emailhttp.CurrentAddressChangeConfirmation{TenantID: "foreign-tenant", CandidateID: challenge.CandidateID, Token: parsed, IdempotencyKey: foreignKey, Network: "127.0.0.1", Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{Tenant: "foreign-tenant", Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)}, Action: "identity.email.change-request", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(user)}}}}); err == nil || out.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("foreign tenant continued the challenge")
	}
	candidateAbsent()
	// A genuine same-tenant user B, with B's own session and fresh proof,
	// presents user A's token and candidate. It must consume neither the token
	// nor B's proof and attach nothing.
	for _, other := range []struct{ name, host string }{{"current-other-user", ""}} {
		human := registerCurrentAddressHuman(t, ctx, client, base, origin, other.host, workers, messages, other.name)
		drainCurrentAddressDeliveries(deliveries)
		proof := proofAs(otpTenant, human.user, human.cookies, human.csrf)
		foreign := currentAddressBrowser{host: other.host, t: t, ctx: ctx, client: client, base: base, origin: origin, cookies: human.cookies, csrf: human.csrf}
		if status, out := foreign.post(other.name, map[string]string{"proofID": proof, "token": oldToken, "candidateID": string(challenge.CandidateID)}, nil); status != 403 && status != 409 || out.Queued {
			t.Fatal("another principal continued user A's challenge", other.name, status)
		}
		var uses, consumed int
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT coalesce(sum(uses),0) FROM capability_identity_one_use WHERE origin_command_id=$1),(SELECT count(*) FROM identity_password.reauthentication_records WHERE proof_id=$2 AND consumed_command_id IS NOT NULL)`, string(challenge.CommandID), proof).Scan(&uses, &consumed); err != nil || uses != 0 || consumed != 0 {
			t.Fatal("foreign attempt consumed custody", other.name, uses, consumed, err)
		}
		candidateAbsent()
	}
	if status, out := browser.post("current-continue", continuation, func(r *http.Request) { r.Header.Del("X-CSRF-Token") }); status != 403 || out.Queued {
		t.Fatal("missing CSRF continued current-address challenge", status)
	}
	loseCurrentAddressAcknowledgement(t, ctx, f, user, "current-continue", func() {
		if status, out := browser.post("current-continue", continuation, nil); status == 202 || out.Queued {
			t.Fatal("abandoned current-address continuation reported success", status)
		}
	})
	candidateAbsent()
	status, pending := browser.post("current-continue", continuation, nil)
	if status != 202 || !pending.Queued || pending.ProofRequired != "new_address" || pending.CandidateID != "" || pending.CommandID == "" || pending.CommandID == challenge.CommandID {
		t.Fatal("old-address confirmation did not queue new-address possession", status, pending.Error)
	}
	if status, replay := browser.post("current-continue", continuation, nil); status != 202 || replay != pending {
		t.Fatal("keyed continuation retry did not return the original result", status, replay.Error)
	}
	var attached int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$3 AND canonical_value=$4 AND NOT verified AND NOT is_primary`, otpTenant, string(user), string(challenge.CandidateID), emailCurrentAddressNew).Scan(&attached); err != nil || attached != 1 {
		t.Fatal("confirmed old address did not attach the original candidate once", attached, err)
	}
	// Attachment advanced identifier authority; a genuine new login carries it.
	currentCookies, currentCSRF := fresh(emailCurrentAddressOld)
	current := browser
	current.cookies, current.csrf = currentCookies, currentCSRF
	if status, out := current.post("current-replayed-token", map[string]string{"proofID": proofFor(currentCookies, currentCSRF), "token": oldToken, "candidateID": string(challenge.CandidateID)}, nil); status != 403 && status != 409 || out.Queued {
		t.Fatal("spent old-address challenge continued again", status)
	}
	newLink, err := url.Parse(deliver(emailCurrentAddressNew))
	if err != nil {
		t.Fatal("new-address link malformed")
	}
	confirmCommand, _ := identity.NewCommandID()
	wire, err := json.Marshal(map[string]string{"token": newLink.Query().Get("token"), "callback": origin + "/login", "commandID": string(confirmCommand)})
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/email/change-confirm", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := io.ReadAll(io.LimitReader(response.Body, 16385))
	_ = response.Body.Close()
	var confirmed emailhttp.ConfirmationResponse
	if json.Unmarshal(payload, &confirmed) != nil || response.StatusCode != 200 || !confirmed.Confirmed || len(response.Cookies()) != 0 {
		t.Fatal("new-address confirmation did not promote", response.StatusCode, confirmed.Error)
	}
	if _, err := workers.ProcessDeliveryOne(ctx, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case recipient := <-notices:
		if recipient != emailCurrentAddressOld {
			t.Fatal("change notice sent to another mailbox")
		}
	case <-ctx.Done():
		t.Fatal("old-address change notice missing")
	}
	notices1 := countCurrentAddressNotices(t, ctx, f)
	// A confirm replay returns the original receipt; it stages no second notice.
	r, err = http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/email/change-confirm", bytes.NewReader(wire))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	response, err = client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ = io.ReadAll(io.LimitReader(response.Body, 16385))
	_ = response.Body.Close()
	var replayed emailhttp.ConfirmationResponse
	if json.Unmarshal(payload, &replayed) != nil || response.StatusCode != 200 || !replayed.Replayed {
		t.Fatal("confirm replay lost its original receipt", response.StatusCode, replayed.Error)
	}
	if notices1 != 1 || countCurrentAddressNotices(t, ctx, f) != 1 {
		t.Fatal("old-address notice not exactly once", notices1)
	}
	if processed, err := workers.ProcessDeliveryOne(ctx, 0); err != nil || processed.Claimed {
		t.Fatal("confirm replay queued another delivery", err)
	}
	var primaries, retained int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND is_primary AND verified AND identifier_id=$3),(SELECT count(*) FROM identity.identifiers WHERE tenant_id=$1 AND user_id=$2 AND identifier_id=$4 AND NOT is_primary AND verified)`, otpTenant, string(user), string(challenge.CandidateID), oldID).Scan(&primaries, &retained); err != nil || primaries != 1 || retained != 1 {
		t.Fatal("primary not replaced exactly once", primaries, retained, err)
	}
	if readSession(cookies) || readSession(currentCookies) {
		t.Fatal("identifier-session invalidation left a saved session admitted")
	}
	latest, _ := fresh(emailCurrentAddressNew)
	if !readSession(latest) {
		t.Fatal("replacement primary cannot authenticate a fresh session")
	}
}

func drainCurrentAddressDeliveries(deliveries <-chan emailChangeDelivery) {
	for {
		select {
		case <-deliveries:
		default:
			return
		}
	}
}

func countCurrentAddressNotices(t *testing.T, ctx context.Context, f liveStores) int {
	t.Helper()
	var notices int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.delivery_intents WHERE tenant_id=$1 AND purpose='identity.email.change-notification'`, otpTenant).Scan(&notices); err != nil {
		t.Fatal(err)
	}
	return notices
}

type currentAddressHuman struct {
	user    identity.UserID
	cookies []*http.Cookie
	csrf    string
}

// registerCurrentAddressHuman signs up, verifies and signs in a genuine user
// through the public HTTPS routes of the tenant that host selects.
func registerCurrentAddressHuman(t *testing.T, ctx context.Context, client *http.Client, base, origin, host string, workers reference.WorkerSet, messages <-chan string, name string) currentAddressHuman {
	t.Helper()
	address := name + "@example.invalid"
	post := func(path string, value any, key string, cookies []*http.Cookie) (*http.Response, []byte) {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		if host != "" {
			r.Host = host
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, e := io.ReadAll(io.LimitReader(response.Body, 16385))
		closed := response.Body.Close()
		if response.StatusCode != 200 || e != nil || closed != nil {
			t.Fatal("genuine other-principal operation", name, path, response.StatusCode, string(body))
		}
		return response, body
	}
	issue := func(method string) (sessionhttp.PreAuthResponse, []*http.Cookie) {
		t.Helper()
		r, wire := post("/v1/session/preauth-issue", map[string]string{"method": method}, "", nil)
		var out sessionhttp.PreAuthResponse
		if json.Unmarshal(wire, &out) != nil || !out.Issued {
			t.Fatal("genuine other-principal flow", name)
		}
		return out, r.Cookies()
	}
	flow, cookies := issue("signup")
	_, wire := post("/v1/password/signup", map[string]any{"flowID": flow.FlowID, "email": address, "password": "synthetic-registration-password", "callbackURL": origin + "/confirm"}, name+"-signup", cookies)
	var registered passwordhttp.SignupResponse
	if json.Unmarshal(wire, &registered) != nil || registered.CommitOutcome != "committed" {
		t.Fatal("genuine other-principal signup", name)
	}
	worker := 0
	if host != "" {
		worker = 1
	}
	if _, err := workers.ProcessDeliveryOne(ctx, worker); err != nil {
		t.Fatal(err)
	}
	var link string
	select {
	case link = <-messages:
	case <-ctx.Done():
		t.Fatal("other-principal verification absent")
	}
	u, err := url.Parse(link)
	if err != nil || u.Query().Get("token") == "" {
		t.Fatal("other-principal verification link")
	}
	id, _ := identity.NewCommandID()
	_, wire = post("/v1/email/verification-confirm", map[string]string{"token": u.Query().Get("token"), "callback": origin + "/confirm", "commandID": string(id)}, "", nil)
	var confirmed emailhttp.ConfirmationResponse
	if json.Unmarshal(wire, &confirmed) != nil || !confirmed.Confirmed || confirmed.Address == nil {
		t.Fatal("other-principal verification", name)
	}
	flow, cookies = issue("password")
	response, wire := post("/v1/password/signin", map[string]any{"flowID": flow.FlowID, "identifier": address, "password": "synthetic-registration-password", "callbackURL": origin + "/reset"}, "", cookies)
	var signed passwordhttp.SigninResponse
	if json.Unmarshal(wire, &signed) != nil || !signed.SignedIn {
		t.Fatal("other-principal signin", name)
	}
	return currentAddressHuman{user: confirmed.Address.UserID, cookies: response.Cookies(), csrf: response.Header.Get("X-CSRF-Token")}
}

// loseCurrentAddressAcknowledgement runs call while every new command claim is
// refused, so the keyed mapping commits but the original never reaches the
// journal. It proves that exactly one new mapping for user was committed and
// that no command claim was written.
func loseCurrentAddressAcknowledgement(t *testing.T, ctx context.Context, f liveStores, user identity.UserID, name string, call func()) {
	t.Helper()
	count := func() (mappings, claims int) {
		t.Helper()
		if err := f.pool.Raw().QueryRow(ctx, `SELECT (SELECT count(*) FROM identity.request_key_mappings WHERE tenant_id=$1 AND actor_id=$2),(SELECT count(*) FROM identity.identity_command_id_claims WHERE tenant_id=$1)`, otpTenant, string(user)).Scan(&mappings, &claims); err != nil {
			t.Fatal(name, err)
		}
		return mappings, claims
	}
	mappings, claims := count()
	if _, err := f.pool.Raw().Exec(ctx, `CREATE FUNCTION public.lose_current_address_ack() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic lost acknowledgement'; END $$; CREATE TRIGGER lose_current_address_ack BEFORE INSERT ON identity.identity_command_id_claims FOR EACH ROW EXECUTE FUNCTION public.lose_current_address_ack()`); err != nil {
		t.Fatal(name, err)
	}
	drop := func() error {
		_, err := f.pool.Raw().Exec(context.WithoutCancel(ctx), `DROP TRIGGER IF EXISTS lose_current_address_ack ON identity.identity_command_id_claims; DROP FUNCTION IF EXISTS public.lose_current_address_ack()`)
		return err
	}
	// A t.Fatal inside call must not leave claim inserts refused for the run.
	t.Cleanup(func() { _ = drop() })
	call()
	if err := drop(); err != nil {
		t.Fatal(name, err)
	}
	afterMappings, afterClaims := count()
	if afterMappings != mappings+1 || afterClaims != claims {
		t.Fatal(name, "did not leave a mapping without a journal claim", mappings, afterMappings, claims, afterClaims)
	}
}
