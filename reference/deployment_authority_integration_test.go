//go:build integration

package reference_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	authoritypg "github.com/faustbrian/go-authorization/v3/postgres"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-identity/reference"
	database "github.com/faustbrian/go-postgres"
)

func TestReferencePostgresDeploymentAuthority(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, sessionCookieCompanion: &referenceCookieCompanionProof{}, deploymentAuthority: true,
	})
}

type referenceDeploymentAuthorityPolicy struct {
	partition authorization.TenantID
	actor     authorization.SubjectID
	authority authorization.ResourceID
}

func (p referenceDeploymentAuthorityPolicy) Decide(ctx context.Context, c authorization.DecisionContext) (authorization.Decision, error) {
	if err := ctx.Err(); err != nil {
		return authorization.Decision{}, err
	}
	r := c.Request
	outcome := authorization.Deny
	if c.PolicyRevision == 9 && r.Tenant == p.partition && r.Subject.Kind == authorization.SubjectServiceAccount && r.Subject.ID == p.actor && r.Action == identity.GlobalAuthorityAdvanceOperation && r.Resource.Type == "identity.deployment-authority" && r.Resource.ID == p.authority {
		outcome = authorization.Allow
	}
	return authorization.Decision{Outcome: outcome, Revision: 9}, nil
}

func configureReferenceDeploymentAuthority(t *testing.T, c *reference.StoreConfiguration) {
	t.Helper()
	if c.OTP == nil || c.HTTPSession == nil || c.HTTPSession.CompanionCache == nil {
		t.Fatal("deployment authority proof requires the original native signup and companion profile")
	}
	contracts := make(map[string]kernel.StatusConsumerContract)
	for _, consumer := range kernel.GlobalAuthorityAdvanceConsumers() {
		contracts[consumer] = kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256([]byte("reference-deployment-authority:" + consumer))}
	}
	c.GlobalAuthorityAdvance = &kernel.GlobalAuthorityAdvanceServiceConfig{
		ControlPlaneTenantID: "reference-control-plane", GlobalAuthorityID: c.OTP.Store.GlobalAuthorityID,
		ActorID: "reference-deployment-operator", ActorPolicyNamespace: "reference-deployment-operators",
		PolicyID: "reference-deployment-authority", RetentionPolicyVersion: 1, ConsumerContracts: contracts,
		Policy: kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: referenceDeploymentAuthorityPolicy{
			partition: "reference-control-plane", actor: "reference-deployment-operator", authority: authorization.ResourceID(c.OTP.Store.GlobalAuthorityID),
		}},
	}
}

// The operator is trusted Go custody, not an HTTP endpoint or a tenant grant.
// This reuses the ordinary HTTPS server, native journal, audit and outbox graph.
func proveReferenceDeploymentAuthority(t *testing.T, ctx context.Context, pool *database.Pool, c reference.StoreConfiguration, features reference.FeatureSet, client *http.Client, base, origin string, cookies []*http.Cookie, primaryReads func() int64) {
	t.Helper()
	n := c.GlobalAuthorityAdvance
	if ctx == nil || pool == nil || client == nil || primaryReads == nil || n == nil || c.HTTPSession == nil || c.HTTPSession.CompanionCache == nil || len(cookies) != 1 || cookies[0] == nil || cookies[0].Value == "" {
		t.Fatal("deployment authority proof requires genuine original HTTPS cookie and primary observation")
	}
	endpoint, err := url.Parse(base)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.Path != "" || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		t.Fatal("deployment authority proof requires the fixture's exact HTTPS endpoint")
	}
	mapped, err := url.Parse(origin)
	if err != nil || mapped.Scheme != "https" || mapped.Host == "" || mapped.User != nil || mapped.Path != "" || mapped.RawQuery != "" || mapped.ForceQuery || mapped.Fragment != "" {
		t.Fatal("deployment authority proof requires the fixture's exact mapped origin")
	}
	operatorScope := authoritypg.AuthorityScope{TenantID: authorization.TenantID(n.ControlPlaneTenantID), PolicyNamespace: n.ActorPolicyNamespace, SubjectID: authorization.SubjectID(n.ActorID)}
	if _, err := authoritypg.InitializeAuthority(ctx, pool.Raw(), operatorScope, time.Second); err != nil {
		t.Fatal("initialize isolated native deployment operator authority", err)
	}
	operator, err := features.GlobalAuthorityAdvance()
	if err != nil {
		t.Fatal("selected deployment authority service unavailable", err)
	}
	commandID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal("allocate deployment authority command", err)
	}
	request := kernel.GlobalAuthorityAdvanceRequest{
		CommandID: commandID, ExpectedGlobalVersion: 1, ActorVersion: 1, Reason: identity.GlobalAuthorityLogout,
		Caller: authorization.DecisionContext{PolicyRevision: authorization.Revision(n.Policy.PolicyVersion), Request: authorization.Request{
			Tenant: authorization.TenantID(n.ControlPlaneTenantID), Subject: authorization.Subject{Kind: authorization.SubjectServiceAccount, ID: authorization.SubjectID(n.ActorID)},
			Action: identity.GlobalAuthorityAdvanceOperation, Resource: authorization.Resource{Type: "identity.deployment-authority", ID: authorization.ResourceID(n.GlobalAuthorityID)},
		}},
	}
	state := func() [5]int64 {
		t.Helper()
		var observed [5]int64
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT version::bigint FROM identity.global_authorities WHERE authority_id=$1),
 (SELECT count(*) FROM identity.global_authority_cascades),
 (SELECT count(*) FROM identity.global_authority_consumers),
 (SELECT count(*) FROM identity.identity_command_id_claims),
 (SELECT count(*) FROM identity.commands WHERE purpose=$2)`, n.GlobalAuthorityID, identity.GlobalAuthorityAdvanceOperation).Scan(&observed[0], &observed[1], &observed[2], &observed[3], &observed[4]); err != nil {
			t.Fatal("observe original deployment authority and native command admission", err)
		}
		return observed
	}
	beforeDenied := state()
	if beforeDenied[0] != 1 || beforeDenied[1] != 0 || beforeDenied[2] != 0 || beforeDenied[4] != 0 {
		t.Fatal("deployment authority proof requires its isolated initial epoch and empty cleanup admission")
	}
	foreignCallers := make(map[string]authorization.DecisionContext)
	for name, change := range map[string]func(*authorization.DecisionContext){
		"another deployment": func(dc *authorization.DecisionContext) { dc.Request.Resource.ID = "other-deployment" },
		"tenant partition":   func(dc *authorization.DecisionContext) { dc.Request.Tenant = otpTenant },
		"another actor":      func(dc *authorization.DecisionContext) { dc.Request.Subject.ID = "tenant-administrator" },
		"human actor":        func(dc *authorization.DecisionContext) { dc.Request.Subject.Kind = authorization.SubjectUser },
	} {
		caller := request.Caller.Clone()
		change(&caller)
		foreignCallers[name] = caller
		denied := request
		denied.Caller = caller
		var forbidden identity.ForbiddenError
		if result, err := operator.Advance(ctx, denied); !errors.As(err, &forbidden) || result.GlobalAuthorityAdvance != nil || result.Outcome == identity.CommitOutcomeCommitted || state() != beforeDenied {
			t.Fatalf("%s acquired or reserved deployment authority", name)
		}
	}
	stale := request
	stale.ActorVersion++
	var forbidden identity.ForbiddenError
	if result, err := operator.Advance(ctx, stale); !errors.As(err, &forbidden) || result.GlobalAuthorityAdvance != nil || state() != beforeDenied {
		t.Fatal("stale operator epoch reserved or advanced deployment authority")
	}

	transport := *client
	transport.Jar = nil
	transport.Timeout = 5 * time.Second
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	read := func(custody []*http.Cookie) (*http.Response, sessionhttp.GetResponse) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/session/get", nil)
		if err != nil {
			t.Fatal("construct ordinary deployment authority session read")
		}
		r.Host = mapped.Host
		for _, cookie := range custody {
			r.AddCookie(cookie)
		}
		response, err := transport.Do(r)
		if err != nil {
			t.Fatal("ordinary deployment authority HTTPS read failed")
		}
		payload, readErr := io.ReadAll(io.LimitReader(response.Body, 16385))
		closeErr := response.Body.Close()
		var result sessionhttp.GetResponse
		if readErr != nil || closeErr != nil || len(payload) > 16384 || response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "application/json" || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || json.Unmarshal(payload, &result) != nil || response.Header.Get("X-CSRF-Token") != "" {
			t.Fatal("deployment authority session read lost bounded private JSON response")
		}
		return response, result
	}
	companionFrom := func(response *http.Response, required bool) *http.Cookie {
		t.Helper()
		issued := response.Cookies()
		if !required && len(issued) == 0 {
			return nil
		}
		if len(issued) != 1 || issued[0].Name != referenceCompanionCookieName || issued[0].Value == "" || !issued[0].Secure || !issued[0].HttpOnly || issued[0].Path != "/" || issued[0].Domain != "" || issued[0].SameSite != cookies[0].SameSite || issued[0].MaxAge != 0 || !issued[0].Expires.IsZero() {
			t.Fatal("ordinary session read did not retain bounded browser-only companion custody")
		}
		return issued[0]
	}
	reads := primaryReads()
	response, baseline := read(cookies)
	// The seal completes before this observation. This upper bound on the
	// original exclusive deadline must not move when a warm read reseals it.
	originalCutoffUpperBound := time.Now().Add(c.HTTPSession.CompanionCache.Codec.MaximumAge)
	if !baseline.Authenticated || baseline.Principal == nil || baseline.Principal.TenantID != otpTenant || baseline.Session == nil || primaryReads() != reads+1 {
		t.Fatal("ordinary original cookie did not authenticate against the existing primary")
	}
	companion := companionFrom(response, true)
	pair := []*http.Cookie{cookies[0], companion}
	reads = primaryReads()
	response, warm := read(pair)
	if !warm.Authenticated || !reflect.DeepEqual(warm, baseline) || primaryReads() != reads {
		t.Fatal("original companion was not genuinely warm before deployment authority advance")
	}
	companionFrom(response, false)

	committed, err := operator.Advance(ctx, request)
	if err != nil || committed.Validate() != nil || committed.Outcome != identity.CommitOutcomeCommitted || committed.GlobalAuthorityAdvance == nil || committed.Binding.UserID != "" || committed.Binding.RecordID != n.GlobalAuthorityID || committed.Binding.TenantID != n.ControlPlaneTenantID || committed.Binding.ActorID != n.ActorID {
		t.Fatal("configured operator did not commit the exact deployment-only authority change", err)
	}
	receipt := committed.GlobalAuthorityAdvance
	if receipt.BeforeVersion != 1 || receipt.AfterVersion != 2 || receipt.Status != identity.RevocationPending || receipt.Generation != 1 || receipt.CascadeID == "" {
		t.Fatal("deployment authority receipt confused epoch advance with completed cleanup")
	}
	reads = primaryReads()
	response, coldDenied := read(cookies)
	assertDenied := func(response *http.Response, result sessionhttp.GetResponse) {
		t.Helper()
		if result.Authenticated || result.Principal != nil || result.Session != nil || result.Anonymous != nil || result.Enrichment != nil || result.NeedsRefresh || result.RefreshEligibleAt != nil || response.Header.Get("X-Session-Version") != "" || len(response.Cookies()) != 0 {
			t.Fatal("advanced deployment authority retained old session authentication or refreshed custody")
		}
	}
	assertDenied(response, coldDenied)
	if primaryReads() != reads+1 {
		t.Fatal("cold post-commit denial did not consult the existing primary")
	}

	// A late warm read exercises resealing without installing a new original
	// credential. Both ciphertexts must retain the first admission's cutoff.
	waitUntil := func(deadline time.Time) {
		t.Helper()
		timer := time.NewTimer(time.Until(deadline))
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			t.Fatal("deployment authority cache proof exceeded fixture deadline")
		}
	}
	waitUntil(originalCutoffUpperBound.Add(-c.HTTPSession.CompanionCache.Codec.MaximumAge / 2))
	reads = primaryReads()
	response, retained := read(pair)
	var resealed *http.Cookie
	if retained.Authenticated {
		if !reflect.DeepEqual(retained, baseline) || primaryReads() != reads {
			t.Fatal("warm old authority changed identity, lifetime or primary admission after commit")
		}
		resealed = companionFrom(response, false)
	} else {
		assertDenied(response, retained)
	}
	waitUntil(originalCutoffUpperBound)
	for _, old := range []*http.Cookie{companion, resealed} {
		if old == nil {
			continue
		}
		reads = primaryReads()
		response, expired := read([]*http.Cookie{cookies[0], old})
		assertDenied(response, expired)
		if primaryReads() != reads+1 {
			t.Fatal("expired original admission bypassed authoritative denial")
		}
	}

	for name, caller := range foreignCallers {
		if result, err := operator.Recover(ctx, commandID, caller); !errors.As(err, &forbidden) || result.GlobalAuthorityAdvance != nil {
			t.Fatalf("%s recovered another deployment's receipt", name)
		}
	}
	if recovered, err := operator.Recover(ctx, commandID, request.Caller); err != nil || !reflect.DeepEqual(recovered, committed) {
		t.Fatal("configured operator could not recover its exact original receipt", err)
	}
	if replayed, err := operator.Advance(ctx, request); err != nil || !reflect.DeepEqual(replayed, committed) {
		t.Fatal("original deployment request was not idempotent", err)
	}
	changed := request
	changed.ExpectedGlobalVersion = 2
	if result, _ := operator.Advance(ctx, changed); result.Outcome != identity.CommitOutcomeConflict || result.GlobalAuthorityAdvance != nil {
		t.Fatal("same command ID accepted a different expected deployment epoch")
	}
	commandBytes, err := base64.RawURLEncoding.DecodeString(string(commandID))
	if err != nil {
		t.Fatal("decode native deployment command identity")
	}
	var cascades, consumers, audits, events int
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM identity.global_authority_cascades WHERE cascade_id=$1 AND authority_id=$2 AND partition_id=$3 AND before_version=1 AND after_version=2 AND state='pending' AND command_key=$4),
 (SELECT count(*) FROM identity.global_authority_consumers WHERE cascade_id=$1 AND state='pending'),
 (SELECT count(*) FROM audit.records WHERE correlation_id=$5 AND action=$6 AND outcome=1),
 (SELECT count(*) FROM public.identity_outbox_bindings WHERE command_id=$4)`, string(receipt.CascadeID), n.GlobalAuthorityID, string(n.ControlPlaneTenantID), commandBytes, string(commandID), identity.GlobalAuthorityAdvanceOperation).Scan(&cascades, &consumers, &audits, &events); err != nil || cascades != 1 || consumers != len(n.ConsumerContracts) || audits != 1 || events != 1 {
		t.Fatal("Reference did not commit exactly one native pending cascade, protected audit and lifecycle effect", err)
	}
	after := state()
	if after != ([5]int64{2, 1, int64(len(n.ConsumerContracts)), beforeDenied[3] + 1, 1}) {
		t.Fatal("denial, recovery or replay changed the exact native deployment admission")
	}
}
