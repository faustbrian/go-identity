//go:build integration

package reference_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	"github.com/faustbrian/go-identity/reference"
	"github.com/faustbrian/go-identity/session"
	"github.com/jackc/pgx/v5"
)

func TestReferenceNativeStoredProviderAccessToken(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{
		postgresBaseline: true, socialProviderRefresh: "rotation", socialProviderAccessToken: true,
	}, true)
}

// The deployment owns rate policy. This declared boundary checks the exact
// authenticated scope and can deny a later retry; it is not a rate algorithm.
type referenceProviderAccessTokenRate struct {
	expected   atomic.Pointer[oauthpg.ProviderAccessTokenRateScope]
	calls      atomic.Int32
	blocked    atomic.Bool
	wrongScope atomic.Bool
	// expiry is the graph's session clock; armed, it expires the admitted
	// session inside the next access-token request-key preparation only.
	expiry *referencePreparationExpiryClock
}

// referencePreparationExpiryClock reads the real time except inside one armed
// call from the named request-key preparation, where it answers a day later
// or the selected fault.
type referencePreparationExpiryClock struct {
	armed  atomic.Bool
	caller string
	// answer replaces the armed reading; nil answers a day later.
	answer atomic.Pointer[func(time.Time) time.Time]
}

func (c *referencePreparationExpiryClock) Now() time.Time {
	now := time.Now()
	pc, _, _, ok := runtime.Caller(1)
	if ok && c.armed.Load() && strings.HasSuffix(runtime.FuncForPC(pc).Name(), c.caller) && c.armed.CompareAndSwap(true, false) {
		if answer := c.answer.Load(); answer != nil {
			return (*answer)(now)
		}
		return now.Add(24 * time.Hour)
	}
	return now
}

func (r *referenceProviderAccessTokenRate) AdmitProviderAccessToken(ctx context.Context, scope oauthpg.ProviderAccessTokenRateScope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.calls.Add(1)
	expected := r.expected.Load()
	if expected == nil || scope.TenantID != expected.TenantID || scope.UserID != expected.UserID || scope.Account != expected.Account || scope.ProviderID != expected.ProviderID {
		r.wrongScope.Store(true)
		return identity.ForbiddenError{}
	}
	if r.blocked.Load() {
		return identity.ForbiddenError{}
	}
	return nil
}

type referenceStoredProviderAccessSnapshot struct {
	accountVersion, socialLinkVersion, vaultVersion, socialConnectionVersion string
	vaultAccountVersion, vaultLinkVersion, grantedScopes                     string
	receivedSeconds, receivedNanoseconds                                     int64
	expirySeconds, expiryNanoseconds                                         int64
	ciphertextDigest                                                         [32]byte
}

func proveReferenceNativeStoredProviderAccessToken(t *testing.T, ctx context.Context, c reference.StoreConfiguration, d reference.ReferenceDependencies, features reference.FeatureSet, account identity.AccountID, user identity.UserID, f *referenceProviderRefreshFixture, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	rate, ok := c.SocialOAuth.AccessTokenRate.(*referenceProviderAccessTokenRate)
	if !ok || rate == nil || rate.calls.Load() != 0 {
		t.Fatal("Reference did not select the original unconsumed native rate authority")
	}
	profile := f.provider.Profile()
	rate.expected.Store(&oauthpg.ProviderAccessTokenRateScope{
		TenantID: otpTenant, UserID: user, Account: account, ProviderID: profile.ID,
	})
	service, err := features.SocialProviderAccessToken()
	if err != nil {
		t.Fatal("obtain the selected Reference stored-token feature", err)
	}
	table := pgx.Identifier{c.SocialOAuth.Schema, "token_sets"}.Sanitize()
	readSnapshot := func() referenceStoredProviderAccessSnapshot {
		t.Helper()
		var snapshot referenceStoredProviderAccessSnapshot
		var digest []byte
		err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT a.version::text,a.social_link_version::text,
 v.version::text,v.social_connection_version::text,v.account_version::text,v.social_link_version::text,
 array_to_string(v.granted_scopes,' '),v.received_at_seconds,v.received_at_nanoseconds,
 v.access_expires_at_seconds,v.access_expires_at_nanoseconds,sha256(v.token_ciphertext)
 FROM `+table+` v JOIN identity.accounts a USING(tenant_id,user_id,account_id)
 WHERE v.tenant_id=$1 AND v.user_id=$2 AND v.account_id=$3`, otpTenant, string(user), string(account)).Scan(
			&snapshot.accountVersion, &snapshot.socialLinkVersion, &snapshot.vaultVersion, &snapshot.socialConnectionVersion,
			&snapshot.vaultAccountVersion, &snapshot.vaultLinkVersion, &snapshot.grantedScopes,
			&snapshot.receivedSeconds, &snapshot.receivedNanoseconds,
			&snapshot.expirySeconds, &snapshot.expiryNanoseconds, &digest)
		if err != nil || len(digest) != 32 {
			t.Fatal("read original linked account and encrypted vault metadata", err)
		}
		copy(snapshot.ciphertextDigest[:], digest)
		return snapshot
	}
	original := readSnapshot()
	if original.vaultVersion != "1" || original.socialConnectionVersion != "1" || original.vaultAccountVersion != original.accountVersion || original.vaultLinkVersion != original.socialLinkVersion || original.grantedScopes != "read write" {
		t.Fatal("actual link did not establish the selected original stored grant")
	}
	expiresAt := time.Unix(original.expirySeconds, original.expiryNanoseconds).UTC()
	receivedAt := time.Unix(original.receivedSeconds, original.receivedNanoseconds).UTC()
	if !expiresAt.Equal(receivedAt.Add(600 * time.Second)) {
		t.Fatal("original vault expiry did not preserve the provider's declared lifetime")
	}
	providerRequests := f.requests.Load()
	if providerRequests == 0 || f.sends.Load() != 0 {
		t.Fatal("setup did not complete the genuine provider link without refresh")
	}
	scopes, err := oauth.NewScopeSet([]string{"read", "write"})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewIdempotencyKey([]byte("reference-stored-access-token"))
	if err != nil {
		t.Fatal(err)
	}
	request := oauthpg.ProviderAccessTokenRequest{
		Access:   oauth.AccessTokenRequest{Account: account, Scopes: scopes, Refresh: oauth.StoredAccessTokenOnly(), IdempotencyKey: key},
		TenantID: otpTenant, Origin: c.SocialOAuth.Origin,
		Caller: authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
			Tenant: otpTenant, Subject: authorization.Subject{Kind: authorization.SubjectUser, ID: authorization.SubjectID(user)},
			Action: "identity.account.access-token", Resource: authorization.Resource{Type: "identity.account", ID: authorization.ResourceID(account)},
			Environment: authorization.Environment{Time: time.Now().UTC()},
		}},
	}
	refreshPossession := func() {
		t.Helper()
		cookies, wire := fresh()
		if len(cookies) != 1 {
			t.Fatal("missing genuine post-link password session")
		}
		csrf, err := session.ParseCSRFToken(wire)
		if err != nil {
			t.Fatal("missing genuine post-link synchronizer", err)
		}
		request.Session = auth.NewBearerCredential(cookies[0].Value)
		request.CSRFToken = csrf
		request.Caller.Request.Environment.Time = time.Now().UTC()
	}
	useAndDestroy := func(result oauth.AccessTokenResult) {
		t.Helper()
		defer result.Destroy()
		if result.Completion() != identity.CommitOutcomeCommitted || !result.ExpiresAt().Equal(expiresAt) || !slices.Equal(result.Scopes(), []string{"read", "write"}) {
			t.Fatal("native disclosure changed original completion, expiry or exact scopes")
		}
		matched := false
		if err := result.Use(ctx, func(_ context.Context, token oauth.AccessTokenBytes) error {
			matched = bytes.Equal(token.Bytes(), []byte("fixture-initial-access"))
			return nil
		}); err != nil || !matched {
			t.Fatal("native disclosure did not borrow the original synthetic access value")
		}
		result.Destroy()
		disclosed := false
		if err := result.Use(ctx, func(context.Context, oauth.AccessTokenBytes) error {
			disclosed = true
			return nil
		}); err == nil || disclosed {
			t.Fatal("destroyed access result remained usable")
		}
	}
	assertOneCommittedAudit := func() {
		t.Helper()
		var successAudits, exactAudits, commands, committed, outbox int
		err := d.PostgreSQL.Raw().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM audit.records WHERE tenant_id=$1 AND subject_type='account' AND subject_id=$2 AND action='identity.oauth.access_token_disclosed' AND outcome=1),
 (SELECT count(*) FROM audit.records a JOIN audit.identity_command_bindings b ON b.event_id=a.record_id
  WHERE a.tenant_id=$1 AND a.subject_type='account' AND a.subject_id=$2 AND a.action='identity.oauth.access_token_disclosed' AND a.outcome=1
  AND convert_from(a.canonical_record,'UTF8')::jsonb #>> '{attributes,retention.class}'='protected'
  AND convert_from(a.canonical_record,'UTF8')::jsonb #>> '{attributes,aggregate.before_version}'='1'
  AND convert_from(a.canonical_record,'UTF8')::jsonb #>> '{attributes,aggregate.after_version}'='1'),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.account.access-token'),
 (SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.account.access-token' AND state='committed'),
 (SELECT count(*) FROM public.identity_outbox_bindings o JOIN identity.commands c ON c.tenant_id=o.tenant_id AND c.command_id=o.command_id
  WHERE c.tenant_id=$1 AND c.purpose='identity.account.access-token')`, otpTenant, string(account)).Scan(&successAudits, &exactAudits, &commands, &committed, &outbox)
		if err != nil || successAudits != 1 || exactAudits != 1 || commands != 1 || committed != 1 || outbox != 0 {
			t.Fatalf("stored read or retry lost its sole protected success audit/commit or emitted lifecycle effects: success_audits=%d exact=%d commands=%d committed=%d outbox=%d error=%v", successAudits, exactAudits, commands, committed, outbox, err)
		}
	}
	assertDenied := func(candidate oauthpg.ProviderAccessTokenRequest) error {
		t.Helper()
		result, err := service.AccessToken(ctx, candidate)
		defer result.Destroy()
		disclosed := false
		useErr := result.Use(ctx, func(context.Context, oauth.AccessTokenBytes) error {
			disclosed = true
			return nil
		})
		if err == nil || result.Completion() != identity.CommitOutcomeInvalid || !result.ExpiresAt().IsZero() || len(result.Scopes()) != 0 || useErr == nil || disclosed {
			t.Fatal("ordinary access denial returned usable disclosure or success metadata")
		}
		return err
	}

	refreshPossession()
	result, err := service.AccessToken(ctx, request)
	defer result.Destroy()
	if err != nil {
		t.Fatalf("actual stored-only native access: error=%T %v", err, err)
	}
	useAndDestroy(result)
	assertOneCommittedAudit()
	if rate.calls.Load() != 1 || rate.wrongScope.Load() {
		t.Fatal("first disclosure did not consult the borrowed rate authority for its exact owner")
	}

	originalBearer := request.Session
	refreshPossession()
	if originalBearer.Token() == request.Session.Token() {
		t.Fatal("replay did not use a genuinely new current session")
	}
	again, err := service.AccessToken(ctx, request)
	defer again.Destroy()
	if err != nil {
		t.Fatalf("same-key same-owner replay with fresh possession: error=%T %v", err, err)
	}
	useAndDestroy(again)
	assertOneCommittedAudit()
	if rate.calls.Load() != 2 || rate.wrongScope.Load() {
		t.Fatal("committed replay skipped current borrowed rate authority")
	}

	changed := request
	changed.Access.Scopes, err = oauth.NewScopeSet([]string{"read"})
	if err != nil {
		t.Fatal(err)
	}
	var conflict identity.ConflictError
	if !errors.As(assertDenied(changed), &conflict) || rate.calls.Load() != 3 {
		t.Fatal("same-key changed intent did not conflict after authenticated native rate admission")
	}
	invalidCSRF := request
	invalidCSRF.CSRFToken = session.CSRFToken{}
	var denied identity.ForbiddenError
	if !errors.As(assertDenied(invalidCSRF), &denied) || rate.calls.Load() != 3 {
		t.Fatal("invalid synchronizer reached rate authority or returned an unrelated result")
	}
	rate.blocked.Store(true)
	if !errors.As(assertDenied(request), &denied) || rate.calls.Load() != 4 || rate.wrongScope.Load() {
		t.Fatal("committed replay did not enforce an ordinary borrowed rate denial")
	}
	assertOneCommittedAudit()
	if readSnapshot() != original {
		t.Fatal("read, replay or denial changed original account, link or encrypted vault generation")
	}
	if f.requests.Load() != providerRequests || f.sends.Load() != 0 {
		t.Fatal("stored read, replay or denial contacted the provider")
	}
	// Definite refusals in request-key preparation are typed denials, never
	// redacted to unavailable: a session that expires between admission and
	// preparation, and an account that holds no stored provider grant.
	rate.blocked.Store(false)
	withKey := func(raw string) oauthpg.ProviderAccessTokenRequest {
		t.Helper()
		refreshPossession()
		next := request
		next.Access.IdempotencyKey, err = identity.NewIdempotencyKey([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return next
	}
	var proofDenied identity.ProofDeniedError
	expired := withKey("reference-stored-access-token-expired")
	rate.expiry.armed.Store(true)
	if !errors.As(assertDenied(expired), &proofDenied) || rate.expiry.armed.Load() {
		t.Fatal("a session expired before preparation was not a typed denial")
	}
	// A clock that moved backwards is an integrity fault: it stays the
	// redacted outage, never a definite denial.
	backwards := func(now time.Time) time.Time { return now.Add(-time.Hour) }
	rate.expiry.answer.Store(&backwards)
	rate.expiry.armed.Store(true)
	var unavailable identity.UnavailableError
	if !errors.As(assertDenied(withKey("reference-stored-access-token-clock-fault")), &unavailable) || rate.expiry.armed.Load() {
		t.Fatal("a preparation clock fault was not unavailable")
	}
	rate.expiry.answer.Store(nil)
	// Deleting the retained token_sets row reproduces exactly the state a
	// token-mode link leaves: an owned linked account with no stored grant.
	if _, err := d.PostgreSQL.Raw().Exec(ctx, `DELETE FROM `+table+` WHERE tenant_id=$1 AND user_id=$2 AND account_id=$3`, otpTenant, string(user), string(account)); err != nil {
		t.Fatal("remove the stored grant, the state a token-mode link leaves", err)
	}
	if !errors.As(assertDenied(withKey("reference-stored-access-token-no-grant")), &proofDenied) {
		t.Fatal("an account without a stored grant was not a typed denial")
	}
}
