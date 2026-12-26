//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bearer "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	organizationhttp "github.com/faustbrian/go-identity/http/organization"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	"github.com/faustbrian/go-identity/password"
	passwordpg "github.com/faustbrian/go-identity/password/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/risk"
	riskpg "github.com/faustbrian/go-identity/risk/postgres"
	"github.com/faustbrian/go-identity/session"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	primitive "github.com/faustbrian/go-password/v2"
	database "github.com/faustbrian/go-postgres"
	"github.com/faustbrian/go-secret-envelope/v2/adapters/keyring"
	"github.com/jackc/pgx/v5"
)

type referenceAdminPasswordSetHTTPFixture struct{ screens *atomic.Int32 }

func TestReferencePostgresAdminPasswordSetHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, mfaEnrollment: true, passwordMFA: true, adminPasswordSetHTTP: &referenceAdminPasswordSetHTTPFixture{}}, true)
}

func (x *referenceAdminPasswordSetHTTPFixture) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	pc := registrationRiskPolicyConfig(9, true)
	pc.HIBP.Operations = append(pc.HIBP.Operations, "identity.admin.user-password-set")
	policy, err := risk.NewPolicy(pc)
	if err != nil {
		t.Fatal(err)
	}
	screening := c.PasswordSignup.Native.Screening
	screening.Policy, screening.Now = policy, nil
	screening.Collect, x.screens = registrationScreening(t, policy, "identity.admin.user-password-set")
	counters := c.PasswordSignup.Counters
	command := *counters.CommandCounters
	command.Policy = policy
	counters.CommandCounters = &command
	keys, err := kernel.NewRequestKeyConfig("reference-admin-password-set", [32]byte{0x71}, *c.PasswordSignin.Native.Coordinator.QueryPolicy)
	if err != nil {
		t.Fatal(err)
	}
	c.AdminPasswordSet = &reference.AdminPasswordSetConfiguration{PolicyID: "reference-admin-password-set", ConfigurationID: "reference-admin-password-set-v1", Screening: screening, Counters: counters, RequestKeys: keys, IntentKey: [32]byte{0x72}, ActiveEnvelopeKeyID: "issue-envelope", MaximumSessions: 100,
		HTTP: &reference.HTTPAdminPasswordSetConfiguration{PolicyID: "reference-admin-password-set", PolicyRevision: 9, MaximumDuration: 2 * time.Second, AdminNamespace: "reference-admin-password-set", AdminKey: [32]byte{0x73}, Denied: func(ctx context.Context, e organizationhttp.AdminRateEvent) error {
			if e.Operation != "identity.admin.user-password-set" || e.Reason != "limited" && e.Reason != "unavailable" {
				t.Error("wrong administrative quota scope")
			}
			return ctx.Err()
		}},
	}
}

func (x *referenceAdminPasswordSetHTTPFixture) prove(t *testing.T, ctx context.Context, f liveStores, features reference.FeatureSet, workers reference.WorkerSet, c reference.StoreConfiguration, policy *referenceAdminPasswordSetPolicy, client *http.Client, base, origin string, messages <-chan string) {
	t.Helper()
	transport := *client
	transport.Jar = nil
	actorCookies, actorCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "keyed-password-admin")
	sessions, err := features.Sessions()
	if err != nil {
		t.Fatal(err)
	}
	actor := organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF)
	otherCookies, otherCSRF := referenceImpersonationAdmin(t, ctx, &transport, base, origin, features, workers, messages, "keyed-password-other-admin")
	target := registerReferenceOrganizationHuman(t, ctx, &transport, base, origin, features, workers, messages, "keyed-password-target")
	policy.actor, policy.target = actor.user, target.user
	proveReferenceAdminPasswordSetPrimaryAge(t, ctx, f, c, actorCookies, actorCSRF, target.user)
	body := func() map[string]any {
		return map[string]any{"userID": string(target.user), "newPassword": "synthetic-keyed-administrator-password", "forceChange": false, "sessionDisposition": "revoke-all", "reason": "helpdesk identity recovery"}
	}
	post := func(t *testing.T, value map[string]any, key, csrf string, cookies []*http.Cookie, originHeader string) (int, passwordhttp.AdminPasswordSetResponse) {
		t.Helper()
		wire, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		defer clear(wire)
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/admin/user-password-set", bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", originHeader)
		r.Header.Set("X-CSRF-Token", csrf)
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		for _, cookie := range cookies {
			r.AddCookie(cookie)
		}
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal("administrative password request transport", err)
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 4097))
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil || len(payload) > 4096 || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || response.Header.Get("Set-Cookie") != "" {
			t.Fatal("unbounded or unsafe administrative response")
		}
		var result passwordhttp.AdminPasswordSetResponse
		if response.StatusCode == http.StatusForbidden && string(payload) == "identity.http.origin_denied\n" {
			return response.StatusCode, passwordhttp.AdminPasswordSetResponse{CommitOutcome: "none", Error: "denied"}
		}
		if json.Unmarshal(payload, &result) != nil || strings.Contains(string(payload), "synthetic-keyed-administrator-password") || strings.Contains(string(payload), actorCookies[0].Value) {
			t.Fatal("invalid or sensitive administrative response")
		}
		return response.StatusCode, result
	}
	versions := func() (uint64, uint64, uint64) {
		t.Helper()
		var u, a, v uint64
		if err := f.pool.Raw().QueryRow(ctx, `SELECT u.version,u.credential_version,c.version FROM identity.users u JOIN identity.credential_references c USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2 AND c.kind=1`, otpTenant, string(target.user)).Scan(&u, &a, &v); err != nil {
			t.Fatal(err)
		}
		return u, a, v
	}
	u, a, v := versions()
	for _, mode := range []string{"missing-force", "force-true", "missing-key", "wrong-csrf", "wrong-admin", "foreign-origin", "unknown-target"} {
		t.Run(mode, func(t *testing.T) {
			value := body()
			key, csrf, cookies, selectedOrigin := "deny-"+mode, actorCSRF, actorCookies, origin
			switch mode {
			case "missing-force":
				delete(value, "forceChange")
			case "force-true":
				value["forceChange"] = true
			case "missing-key":
				key = ""
			case "wrong-csrf":
				csrf = otherCSRF
			case "wrong-admin":
				cookies, csrf = otherCookies, otherCSRF
			case "foreign-origin":
				selectedOrigin = "https://foreign.invalid"
			case "unknown-target":
				value["userID"] = "AAAAAAAAAAAAAAAAAAAAAQ"
			}
			status, out := post(t, value, key, csrf, cookies, selectedOrigin)
			if status != 400 && status != 401 && status != 403 || out.CredentialVersion != 0 || out.SessionRevocation != nil || out.CommitOutcome == "committed" {
				t.Fatal("denied administrator input reported success", status)
			}
			if nu, na, nv := versions(); nu != u || na != a || nv != v || x.screens.Load() != 0 {
				t.Fatal("denial reached screening or changed target")
			}
		})
	}
	// A target whose password credential is disabled cannot succeed on retry,
	// so the restored target-state refusal is 403, not a retryable 503.
	setEnabled := func(enabled bool) {
		t.Helper()
		changed, err := f.pool.Raw().Exec(ctx, `UPDATE identity.credential_references SET enabled=$3 WHERE tenant_id=$1 AND user_id=$2 AND kind=1`, otpTenant, string(target.user), enabled)
		if err != nil || changed.RowsAffected() != 1 {
			t.Fatal("owned disabled-credential fixture", err)
		}
	}
	setEnabled(false)
	status, disabled := post(t, body(), "disabled-target-password-key", actorCSRF, actorCookies, origin)
	setEnabled(true)
	if status != 403 || disabled.Error != "denied" || disabled.CommitOutcome == "committed" || disabled.CredentialVersion != 0 || disabled.SessionRevocation != nil {
		t.Fatal("disabled target credential was not a definite refusal", status, disabled.Error)
	}
	if nu, na, nv := versions(); nu != u || na != a || nv != v || x.screens.Load() != 0 {
		t.Fatal("disabled target refusal reached screening or changed target")
	}
	status, out := post(t, body(), "original-administrator-password-key", actorCSRF, actorCookies, origin)
	if status != 200 || out.CommitOutcome != "committed" || out.CommandID == "" || out.CredentialVersion != v+1 || out.SessionRevocation == nil || out.SessionRevocation.Status != "completed" || out.SessionRevocation.AuthorityVersion != a+1 {
		t.Fatal("keyed admin password transition", status, out.CommitOutcome)
	}
	if nu, na, nv := versions(); nu != u+1 || na != a+1 || nv != v+1 || x.screens.Load() != 1 {
		t.Fatal("native effect or screening was not exact")
	}
	status, retry := post(t, body(), "original-administrator-password-key", actorCSRF, actorCookies, origin)
	if status != 200 || retry.CommandID != out.CommandID || retry.CommitOutcome != out.CommitOutcome || retry.CredentialVersion != out.CredentialVersion || retry.SessionRevocation == nil || *retry.SessionRevocation != *out.SessionRevocation || x.screens.Load() != 1 {
		t.Fatal("exact retry was not original receipt-only", status)
	}
	changed := body()
	changed["reason"] = "different immutable reason"
	status, conflict := post(t, changed, "original-administrator-password-key", actorCSRF, actorCookies, origin)
	if status != 409 || conflict.CommitOutcome != "conflict" || conflict.CredentialVersion != 0 || conflict.SessionRevocation != nil || x.screens.Load() != 1 {
		t.Fatal("same-key changed intent did not conflict", status)
	}
	var active int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM session_store.sessions WHERE tenant_id=$1 AND user_id=$2 AND state='active'`, otpTenant, string(target.user)).Scan(&active); err != nil || active != 0 {
		t.Fatal("target sessions not revoked", err)
	}
	if organizationHumanFromSession(t, ctx, sessions, actorCookies, actorCSRF).user != actor.user {
		t.Fatal("administrator session was changed")
	}
	fresh, _ := referencePasswordLogin(t, ctx, f, &transport, base, origin, nil, c.PasswordSignin.Native, "synthetic-keyed-administrator-password", "keyed-password-target@example.invalid")
	if !fresh.SignedIn || fresh.SessionID == target.sessionID {
		t.Fatal("new password did not establish a fresh native session")
	}
	proveReferenceClientMutationSignout(t, ctx, &transport, base, origin, actorCookies, actorCSRF)
	status, stale := post(t, body(), "original-administrator-password-key", actorCSRF, actorCookies, origin)
	if status != 401 && status != 403 || stale.CredentialVersion != 0 || stale.SessionRevocation != nil || x.screens.Load() != 1 {
		t.Fatal("stale administrator retained receipt access", status)
	}
	var commands int
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.admin.user-password-set'`, otpTenant).Scan(&commands); err != nil || commands != 1 {
		t.Fatal("retry created another administrative command", err)
	}
	// The digest-bound record holds only the free-text reference; the exact
	// reason lives beside it for the target user, where anonymization can
	// erase it without touching the record.
	var auditCount int
	var exactReason bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT count(*),coalesce(bool_and(convert_from(r.canonical_record,'UTF8')::jsonb #>> '{attributes,admin.reason}'='free-text:v1'
 AND t.free_text=$3 AND t.subject_id=$4 AND t.tenant_id=r.tenant_id),false)
 FROM audit.records r JOIN audit.record_free_text t ON t.record_id=r.record_id AND t.attribute_key='admin.reason'
 WHERE r.tenant_id=$1 AND r.correlation_id=$2 AND r.action='identity.admin.user-password-set'`,
		otpTenant, string(out.CommandID), "helpdesk identity recovery", string(target.user)).Scan(&auditCount, &exactReason); err != nil || auditCount != 1 || !exactReason {
		t.Fatal("required original audit reason was not kept exactly beside its reference record", err)
	}
	// The composed worker reconciler serves keyed sets; the committed one
	// leaves nothing to settle.
	if settled, page, err := workers.ReconcileAbandonedAdminPasswordSets(ctx, kernel.AbandonedFeatureCursor{}, 64); err != nil || settled != (passwordpg.AbandonedCompletionReconcileResult{}) || page.More {
		t.Fatal("the abandoned admin password set reconciler is unavailable", err, settled)
	}
	// The original administrator signed out above; the other, still signed
	// in, is now the authorized one and loses a set.
	abandoner := organizationHumanFromSession(t, ctx, sessions, otherCookies, otherCSRF)
	policy.actor = abandoner.user
	proveReferenceAbandonedKeyedAdminPasswordSet(t, ctx, f, workers, c, abandoner.user, target.user, otherCookies, otherCSRF, origin)
}

// proveReferenceAbandonedKeyedAdminPasswordSet loses a keyed set's connection
// after its replacement write and before COMMIT reaches PostgreSQL. The
// composed worker rolls the command back, and a retry with the same
// idempotency key then receives the NotCommitted receipt, not a new set.
func proveReferenceAbandonedKeyedAdminPasswordSet(t *testing.T, ctx context.Context, f liveStores, workers reference.WorkerSet, c reference.StoreConfiguration, actor, target identity.UserID, cookies []*http.Cookie, csrfToken, origin string) {
	t.Helper()
	p, login := c.AdminPasswordSet, c.PasswordSignin.Native
	keys, err := keyring.New(map[string][]byte{"issue-envelope": bytes.Repeat([]byte{0x71}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	keyed := func(pool *database.Pool) *passwordpg.KeyedAdminPasswordSetService {
		t.Helper()
		clock := c.Session.Native.Execution.Clock
		validation := c.Session.Native.Validation
		validation.Clock = clock
		counters, err := riskpg.NewRepository(p.Counters)
		if err != nil {
			t.Fatal(err)
		}
		screening, verifier := p.Screening, login.Verifier
		screening.Now, verifier.Now = clock.Now, clock.Now
		native, err := passwordpg.NewAdminPasswordSetService(pool, passwordpg.AdminPasswordSetConfig{Repository: login.Repository, Coordinator: login.Coordinator, Session: sessionpg.SessionServiceConfig{Repository: login.Session, Profile: login.Profile, Validation: validation}, CSRF: login.CSRFKey, Screening: screening, Verifier: verifier, Counters: counters, PolicyID: p.PolicyID, Origin: c.PasswordSignin.PreAuth.Origin, RevokeAllSessions: true, MaximumSessions: p.MaximumSessions})
		if err != nil {
			t.Fatal(err)
		}
		config, err := passwordpg.NewKeyedAdminPasswordSetConfig(p.RequestKeys, p.IntentKey, p.ActiveEnvelopeKeyID, p.ConfigurationID)
		if err != nil {
			t.Fatal(err)
		}
		service, err := passwordpg.NewKeyedAdminPasswordSetService(native, config, keys)
		if err != nil {
			t.Fatal(err)
		}
		return service
	}
	fault := &completionCommitFault{adminPasswordSet: true, beforeCommit: true}
	faultPool, err := database.Connect(ctx, database.Config{DSN: f.pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 2, Configure: func(pc *database.PoolConfig) error {
		pc.ConnConfig.DialFunc = fault.dial
		pc.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := faultPool.Shutdown(ctx); err != nil {
			t.Error("abandoned keyed admin password set pool shutdown", err)
		}
	}()
	csrf, err := session.ParseCSRFToken(csrfToken)
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("abandoned-keyed-administrator-password"))
	if err != nil {
		t.Fatal(err)
	}
	request := func() password.KeyedAdminPasswordSetRequest {
		secret, err := primitive.NewSecret([]byte("synthetic-abandoned-keyed-administrator-password"))
		if err != nil {
			t.Fatal(err)
		}
		return password.KeyedAdminPasswordSetRequest{TenantID: otpTenant, TargetSubjectID: identity.SubjectID(target), Session: bearer.NewBearerCredential(cookies[0].Value), CSRFToken: csrf, NewPassword: secret, SessionDisposition: session.NewRevokeAllPolicy(), Reason: "abandoned helpdesk recovery", IdempotencyKey: key, Origin: origin, Network: "127.0.0.1",
			Caller: authorization.DecisionContext{PolicyRevision: authorization.Revision(p.RequestKeys.Policy.PolicyVersion), Request: authorization.Request{Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(actor)}, Action: "identity.admin.user-password-set", Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(target)}}}}
	}
	lost := request()
	fault.armed.Store(true)
	out, err := keyed(faultPool).Set(ctx, lost)
	fault.armed.Store(false)
	lost.NewPassword.Destroy()
	if err == nil || !fault.hit.Load() || out.Outcome == identity.CommitOutcomeCommitted || out.CommandID == "" {
		t.Fatal("the lost keyed admin password set fabricated a commitment", out.Outcome, err)
	}
	command, err := base64.RawURLEncoding.DecodeString(string(out.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	var state string
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM identity.commands WHERE command_id=$1`, command).Scan(&state); err != nil || state != "pending" {
		t.Fatal("the lost keyed admin password set left no pending command", state, err)
	}
	bounded, stop := context.WithTimeout(ctx, 10*time.Second)
	defer stop()
	for {
		settled, _, err := workers.ReconcileAbandonedAdminPasswordSets(bounded, kernel.AbandonedFeatureCursor{}, 64)
		if err == nil && settled.Settled == 1 {
			break
		}
		if err != nil || settled.Unsettleable != 0 || settled.Contended != 0 {
			t.Fatal("the abandoned keyed admin password set was refused", settled, err)
		}
		select {
		case <-bounded.Done():
			t.Fatal("the abandoned keyed admin password set was not reconciled")
		case <-time.After(20 * time.Millisecond):
		}
	}
	if err := f.pool.Raw().QueryRow(ctx, `SELECT state FROM identity.commands WHERE command_id=$1`, command).Scan(&state); err != nil || state != "aborted" {
		t.Fatal("the reconciled keyed admin password set did not end aborted", state, err)
	}
	retry := request()
	defer retry.NewPassword.Destroy()
	receipt, err := keyed(f.pool).Set(ctx, retry)
	if receipt.CommandID != out.CommandID || receipt.Outcome != identity.CommitOutcomeNotCommitted || receipt.CredentialVersion != 0 || receipt.SessionRevocation != (session.RevocationResult{}) {
		t.Fatal("the same-key retry did not receive the aborted receipt", receipt.Outcome, err)
	}
	// A keyed set lost before its command claim leaves only its sealed
	// input. The expiry worker lists it and, before the administrator's
	// sealed validity ceiling, leaves it live.
	claimFault := &completionCommitFault{commandClaim: true, beforeCommit: true}
	claimPool, err := database.Connect(ctx, database.Config{DSN: f.pool.Raw().Config().ConnConfig.ConnString(), MaxConns: 2, Configure: func(pc *database.PoolConfig) error {
		pc.ConnConfig.DialFunc = claimFault.dial
		pc.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := claimPool.Shutdown(ctx); err != nil {
			t.Error("unstarted keyed admin password set pool shutdown", err)
		}
	}()
	unstarted := request()
	unstarted.IdempotencyKey, err = identity.NewIdempotencyKey([]byte("unstarted-keyed-administrator-password"))
	if err != nil {
		t.Fatal(err)
	}
	claimFault.armed.Store(true)
	lostClaim, err := keyed(claimPool).Set(ctx, unstarted)
	claimFault.armed.Store(false)
	unstarted.NewPassword.Destroy()
	if err == nil || !claimFault.hit.Load() || lostClaim.Outcome == identity.CommitOutcomeCommitted {
		t.Fatal("the keyed set lost before its claim fabricated a commitment", lostClaim.Outcome, err)
	}
	expired, page, err := workers.ExpireAbandonedAdminPasswordSetKeys(ctx, kernel.ExpirableRequestKey{}, 64)
	if err != nil || expired.Live != 1 || expired.Expired != 0 || expired.Unexpirable != 0 || len(page.Keys) != 1 || page.More {
		t.Fatal("the expiry worker did not keep a live unstarted key", expired, err)
	}
	var retained bool
	if err := f.pool.Raw().QueryRow(ctx, `SELECT request_preparation_ciphertext IS NOT NULL FROM identity.request_key_mappings
 WHERE route_id='identity.admin.user-password-set' AND command_id=decode(translate($1,'-_','+/')||repeat('=',(4-length($1)%4)%4),'base64')`, string(page.Keys[0].CommandID)).Scan(&retained); err != nil || !retained {
		t.Fatal("a live unstarted key lost its sealed input", err)
	}
}

type referenceAdminPasswordSetClock struct{ now time.Time }

func (c referenceAdminPasswordSetClock) Now() time.Time { return c.now }

// Advance only the existing injected observation clock over genuine retained
// primary rows. This distinguishes an authenticated ordinary session from the
// stricter original fifteen-minute password/TOTP admission; no rows are seeded
// or modified and no historical observation is renewed.
func proveReferenceAdminPasswordSetPrimaryAge(t *testing.T, ctx context.Context, f liveStores, c reference.StoreConfiguration, cookies []*http.Cookie, csrf string, target identity.UserID) {
	t.Helper()
	login := c.PasswordSignin.Native
	validation := c.Session.Native.Validation
	validation.Clock = c.Session.Native.Execution.Clock
	config := sessionpg.SessionServiceConfig{Repository: login.Session, Profile: login.Profile, Validation: validation}
	reader, err := sessionpg.NewMFAPasswordSessionService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	token, err := session.ParseToken(cookies[0].Value)
	if err != nil {
		t.Fatal("genuine administrator token format")
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		t.Fatal(err)
	}
	request := session.GetRequest{TenantID: otpTenant, Credential: credential}
	read, err := reader.Get(ctx, request)
	if err != nil || !read.Authenticated {
		t.Fatal("genuine administrator primary absent")
	}
	spec, err := read.Session.Bindings()
	if err != nil {
		t.Fatal(err)
	}
	config.Validation.Clock = referenceAdminPasswordSetClock{now: spec.Authentication.Proof.IssuedAt.Add(15 * time.Minute)}
	agedReader, err := sessionpg.NewMFAPasswordSessionService(f.pool, config)
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := agedReader.Get(ctx, request)
	if err != nil || !ordinary.Authenticated {
		t.Fatal("age witness lost ordinary primary authority before freshness gate", err)
	}
	source, err := sessionpg.NewAdminPasswordSetActorSource(f.pool, config, login.CSRFKey)
	if err != nil {
		t.Fatal(err)
	}
	synchronizer, err := session.ParseCSRFToken(csrf)
	if err != nil {
		t.Fatal("genuine administrator synchronizer format")
	}
	if _, err := source.Prepare(ctx, request, synchronizer, target); err == nil {
		t.Fatal("original fifteen-minute password cutoff admitted")
	}
}
