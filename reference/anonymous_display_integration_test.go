//go:build integration

package reference_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/anonymous"
	deliverypg "github.com/faustbrian/go-identity/delivery/postgres"
	anonymoushttp "github.com/faustbrian/go-identity/http/anonymous"
	passwordhttp "github.com/faustbrian/go-identity/http/password"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	database "github.com/faustbrian/go-postgres"
)

type referenceAnonymousDisplayJourney struct {
	before          referenceAnonymousDisplaySnapshot
	target, session string
	server          atomic.Pointer[reference.Server]
}

func (j *referenceAnonymousDisplayJourney) handler(server *reference.Server) http.Handler {
	j.server.Store(server)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		j.server.Load().Handler().ServeHTTP(w, r)
	})
}

type referenceAnonymousDisplayReuse struct {
	config        reference.StoreConfiguration
	dependencies  reference.ReferenceDependencies
	worker        deliverypg.WorkerConfig
	server        reference.ReferenceConfig
	selected      reference.StoreSet
	targetCookies []*http.Cookie
	targetCSRF    string
	call          func(string, string, string, string, string, []*http.Cookie, ...string) (*http.Response, []byte)
	original      anonymous.UpgradeRecoveryRequest
}

func (j *referenceAnonymousDisplayJourney) featureOff(t *testing.T, ctx context.Context, reuse referenceAnonymousDisplayReuse) {
	t.Helper()
	if err := reuse.selected.Close(ctx); err != nil {
		t.Fatal("selected graph close before feature-off reopen", err)
	}
	config := reuse.config
	guest, upgrade := *config.Anonymous, *config.Anonymous.Upgrade
	upgrade.DisplayNameTransfer, upgrade.DisplayNameTransferHistory = false, true
	guest.Upgrade, config.Anonymous = &upgrade, &guest
	stores, err := reference.ComposeStores(config, reuse.dependencies)
	if err != nil {
		t.Fatal("history-only graph reopen", err)
	}
	defer func() {
		bounded, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := stores.Close(bounded); err != nil {
			t.Error("history-only graph close", err)
		}
	}()
	providers, err := reference.ComposeProviders(stores)
	if err != nil {
		t.Fatal(err)
	}
	workers, err := reference.ComposeWorkers(stores, providers, reuse.worker)
	if err != nil {
		t.Fatal(err)
	}
	features, err := reference.ComposeFeatures(stores, providers, workers)
	if err != nil {
		t.Fatal(err)
	}
	server, err := reference.NewServer(reuse.server, reuse.dependencies, features)
	if err != nil {
		t.Fatal(err)
	}
	if err := features.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("history-only reopened graph lost readiness", ready.Failures)
	}
	j.server.Store(server)
	owner, err := features.Anonymous()
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := owner.RecoverUpgrade(ctx, reuse.original)
	if err != nil || recovered.Outcome != identity.CommitOutcomeCommitted || !recovered.Replayed || recovered.Preparation != reuse.original.Preparation || recovered.Recovery != reuse.original.Recovery || recovered.Session.Token != (session.Token{}) || recovered.CSRFToken != (session.CSRFToken{}) {
		t.Fatal("feature-off graph lost original selected history or redelivered", err)
	}
	call := reuse.call
	response, wire := call("POST", "/v1/session/preauth-issue", `{"method":"anonymous"}`, "", "", nil)
	var flow sessionhttp.PreAuthResponse
	if response.StatusCode != 200 || json.Unmarshal(wire, &flow) != nil || !flow.Issued {
		t.Fatal("feature-off guest initiation", response.StatusCode)
	}
	flowCookies := response.Cookies()
	body, _ := json.Marshal(map[string]string{"flowID": string(flow.FlowID), "callbackURL": ""})
	response, wire = call("POST", "/v1/anonymous/signin", string(body), "feature-off-guest", "", flowCookies)
	var signed anonymoushttp.SigninResponse
	if response.StatusCode != 200 || json.Unmarshal(wire, &signed) != nil || !signed.SignedIn {
		t.Fatal("feature-off genuine guest signin", response.StatusCode, signed.Error)
	}
	guestCSRF, cookies := response.Header.Get("X-CSRF-Token"), response.Cookies()
	for _, cookie := range flowCookies {
		if cookie.Name == "__Host-identity_device" {
			cookies = append(cookies, cookie)
		}
	}
	response, wire = call("GET", "/v1/session/get", "", "", "", cookies)
	var read sessionhttp.GetResponse
	if response.StatusCode != 200 || json.Unmarshal(wire, &read) != nil || read.Anonymous == nil || !read.Anonymous.Recognized {
		t.Fatal("feature-off guest recognition", response.StatusCode)
	}
	guestID := read.Anonymous.Principal.UserID
	verification, _ := json.Marshal(map[string]string{"password": "synthetic-registration-password", "purpose": "identity.password.verify", "action": "identity.anonymous.upgrade", "audience": config.PasswordSignin.Native.Profile.Audience})
	response, wire = call("POST", "/v1/password/verify", string(verification), "", reuse.targetCSRF, reuse.targetCookies)
	var proof passwordhttp.VerificationResponse
	if response.StatusCode != 200 || json.Unmarshal(wire, &proof) != nil || !proof.Verified || proof.Proof == nil {
		t.Fatal("feature-off target action proof", response.StatusCode, proof.Error)
	}
	for _, cookie := range reuse.targetCookies {
		if cookie.Name == "__Host-session" {
			cookies = append(cookies, cookie)
		}
	}
	before := j.snapshot(t, ctx, reuse.dependencies.PostgreSQL)
	upgradeCall := func(disposition, key string) (*http.Response, anonymoushttp.UpgradeResponse) {
		body, _ := json.Marshal(map[string]any{"guestID": guestID, "expectedVersion": 1, "proofID": proof.Proof.ProofID, "conflicts": []map[string]string{{"field": "profile.display_name", "disposition": disposition}}})
		response, wire := call("POST", "/v1/anonymous/upgrade", string(body), key, guestCSRF, cookies, reuse.targetCSRF)
		var result anonymoushttp.UpgradeResponse
		if json.Unmarshal(wire, &result) != nil {
			t.Fatal("feature-off upgrade response")
		}
		return response, result
	}
	response, denied := upgradeCall("keep_source", "feature-off-transfer-denied")
	if response.StatusCode != 400 || denied.Upgraded || len(response.Cookies()) != 0 || response.Header.Get("X-CSRF-Token") != "" {
		t.Fatal("retained history enabled selected route or delivery", response.StatusCode, denied.Error)
	}
	response, ordinary := upgradeCall("keep_target", "feature-off-ordinary-upgrade")
	if response.StatusCode != 200 || !ordinary.Upgraded || ordinary.CommitOutcome != "committed" {
		t.Fatal("history-only graph lost genuine ordinary upgrade", response.StatusCode, ordinary.Error)
	}
	if j.snapshot(t, ctx, reuse.dependencies.PostgreSQL) != before {
		t.Fatal("feature-off ordinary upgrade transferred profile or changed target authority")
	}
	var permanent []*http.Cookie
	for _, cookie := range response.Cookies() {
		if cookie.Name == "__Host-session" {
			permanent = append(permanent, cookie)
		}
	}
	if len(permanent) != 1 {
		t.Fatal("feature-off ordinary upgrade omitted permanent cookie")
	}
	for _, cookie := range cookies {
		if cookie.Name == "__Host-identity_device" {
			permanent = append(permanent, cookie)
		}
	}
	response, wire = call("GET", "/v1/session/get", "", "", "", permanent)
	read = sessionhttp.GetResponse{}
	if response.StatusCode != 200 || json.Unmarshal(wire, &read) != nil || !read.Authenticated || read.Anonymous != nil {
		t.Fatal("feature-off ordinary upgrade session unusable", response.StatusCode)
	}
	if ready := server.Readiness(ctx); !ready.Ready {
		t.Fatal("feature-off ordinary execution lost retained readiness", ready.Failures)
	}
}

type referenceAnonymousDisplaySnapshot struct {
	protected, name string
	version         uint64
}

func TestReferencePostgresAnonymousDisplayNameTransferHTTP(t *testing.T) {
	proveReferenceAnonymousHTTPDisplay(t, true, false, false, nil, nil, &referenceAnonymousDisplayJourney{},
		anonymous.Conflict{Field: "profile.display_name", Disposition: anonymous.KeepSource},
		anonymous.Conflict{Field: "identifier.email", Disposition: anonymous.KeepTarget})
}

func (j *referenceAnonymousDisplayJourney) configure(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	// This separate source document changes only selected anonymous visibility;
	// ordinary permanent signup retains its existing Personal name policy.
	schema := identity.AttributeSchema{ID: "reference-anonymous-public-display", Version: 1, Fields: []identity.FieldPolicy{{Name: "name", Kind: identity.AttributeString, Cardinality: identity.CardinalityScalar, Normalization: identity.NormalizeNone, InputPermission: identity.FieldWrite, OutputPermission: identity.FieldRead, WriteAuthorization: identity.FieldWriteSystem, Sensitivity: identity.SensitivityPublic, MigrationVersion: 1}}}
	fields, err := identity.NewAttributeProcessor(schema, c.OTP.RequestKeys.Policy.Authorization, func(ctx context.Context, _ identity.NormalizationPolicy, value identity.AttributeScalar) (identity.AttributeScalar, error) {
		return value, ctx.Err()
	}, identity.AttributeProcessorConfig{Clock: clock.System{}, MaximumDuration: time.Second, PolicyVersion: 9, ValidateCanonicalUserID: func(ctx context.Context, user identity.UserID) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := identity.ParseSubjectID(string(user))
		return err
	}, ValidateValue: func(ctx context.Context, _ identity.FieldPolicy, _ identity.AttributeValue) error { return ctx.Err() }})
	if err != nil {
		t.Fatal(err)
	}
	c.Anonymous.Signin.FieldSchema, c.Anonymous.Signin.Fields = schema, fields
	c.Anonymous.Upgrade.DisplayNameTransfer = true
}

func (j *referenceAnonymousDisplayJourney) capture(t *testing.T, ctx context.Context, pool *database.Pool, target, originalSession string) {
	t.Helper()
	j.target, j.session = target, originalSession
	j.before = j.snapshot(t, ctx, pool)
	if j.before.name == "Guest" {
		t.Fatal("permanent fixture does not distinguish source name")
	}
}

func (*referenceAnonymousDisplayJourney) checkSchemaReadiness(t *testing.T, ctx context.Context, server *reference.Server, pool *database.Pool) {
	t.Helper()
	if _, err := pool.Raw().Exec(ctx, `ALTER TABLE anonymous_store.upgrades RENAME CONSTRAINT upgrades_display_name_scope_v1 TO upgrades_display_name_scope_probe`); err != nil {
		t.Fatal("selected successor presence fixture", err)
	}
	defer func() {
		bounded, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := pool.Raw().Exec(bounded, `ALTER TABLE anonymous_store.upgrades RENAME CONSTRAINT upgrades_display_name_scope_probe TO upgrades_display_name_scope_v1`); err != nil {
			t.Error("selected successor fixture restoration", err)
		}
	}()
	if ready := server.Readiness(ctx); ready.Ready || !slices.Contains(ready.Failures, "schema_incompatible") {
		t.Fatal("selected readiness accepted a missing successor constraint")
	}
}

func (j *referenceAnonymousDisplayJourney) snapshot(t *testing.T, ctx context.Context, pool *database.Pool) referenceAnonymousDisplaySnapshot {
	t.Helper()
	var got referenceAnonymousDisplaySnapshot
	// Kernel profileSelect/decodeProfileRow treats an absent built-in profile
	// as empty Name/Image while retaining the actual complete attribute document.
	if err := pool.Raw().QueryRow(ctx, `SELECT jsonb_build_array(
 to_jsonb(u)-'version',coalesce(p.image,''),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY schema_id) FROM identity.user_attributes a WHERE tenant_id=$1 AND user_id=$2),
 (SELECT jsonb_agg(to_jsonb(i) ORDER BY identifier_id) FROM identity.identifiers i WHERE tenant_id=$1 AND user_id=$2),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY credential_id) FROM identity.credential_references c WHERE tenant_id=$1 AND user_id=$2),
 (SELECT to_jsonb(s) FROM session_store.sessions s WHERE tenant_id=$1 AND session_id=$3),
 (SELECT to_jsonb(f) FROM identity_mfa.factor_authorities f WHERE tenant_id=$1 AND user_id=$2)
 )::text,coalesce(p.name,''),u.version FROM identity.users u LEFT JOIN identity.user_profiles p USING(tenant_id,user_id) WHERE u.tenant_id=$1 AND u.user_id=$2`, otpTenant, j.target, j.session).Scan(&got.protected, &got.name, &got.version); err != nil {
		t.Fatal("original permanent authority/profile snapshot", err)
	}
	return got
}

func (j *referenceAnonymousDisplayJourney) checkRollback(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	var reached bool
	if err := pool.Raw().QueryRow(ctx, `SELECT is_called FROM public.anonymous_display_fault_reached`).Scan(&reached); err != nil || !reached {
		t.Fatal("selected rollback did not reach actual protected effects", err)
	}
	if j.snapshot(t, ctx, pool) != j.before {
		t.Fatal("required upgrade failure retained a selected profile change")
	}
}

func (*referenceAnonymousDisplayJourney) failureSQL() string {
	return `CREATE SEQUENCE public.anonymous_display_fault_reached;
CREATE FUNCTION anonymous_upgrade_fixture_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
 IF NEW.topic='anonymous.upgraded.v1' THEN
  IF NOT EXISTS(SELECT 1 FROM identity.user_profiles WHERE name='Guest') OR
   NOT EXISTS(SELECT 1 FROM anonymous_store.upgrades) OR
   NOT EXISTS(SELECT 1 FROM identity_password.reauthentication_records WHERE consumed_command_id IS NOT NULL) OR
   NOT EXISTS(SELECT 1 FROM session_store.anonymous_disposals WHERE purpose='identity.anonymous.upgrade')
  THEN RAISE EXCEPTION 'selected protected effects absent'; END IF;
  PERFORM nextval('public.anonymous_display_fault_reached');
  RAISE EXCEPTION 'synthetic anonymous upgrade rollback';
 END IF;
 RETURN NEW; END $$;
CREATE TRIGGER anonymous_upgrade_fixture_fail BEFORE INSERT ON public.outbox_messages FOR EACH ROW EXECUTE FUNCTION anonymous_upgrade_fixture_fail()`
}

func (j *referenceAnonymousDisplayJourney) checkCommitted(t *testing.T, ctx context.Context, pool *database.Pool) {
	t.Helper()
	after := j.snapshot(t, ctx, pool)
	if after.protected != j.before.protected || after.name != "Guest" || after.version != j.before.version+1 {
		t.Fatal("selected HTTP upgrade did not retain target authority and copy only admitted name once")
	}
}
