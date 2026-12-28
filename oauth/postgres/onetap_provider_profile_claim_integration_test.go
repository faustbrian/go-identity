//go:build integration

package postgres

import (
	"context"
	"crypto"
	"errors"
	"sync"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"

	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	database "github.com/faustbrian/go-postgres"
)

// oneTapProfileClaimFixture composes a Google popup and a signed-assertion
// popup start for one Google provider client in one schema, both selecting
// the same provider epoch.
type oneTapProfileClaimFixture struct {
	ctx              context.Context
	pool             *database.Pool
	config           OneTapStartConfig
	popup, assertion *OneTapStartService
	operator         *ProviderAuthorityOperator
	key              ProviderAuthorityKey
	register         ProviderAuthorityChange
}

func newOneTapProfileClaimFixture(t *testing.T) oneTapProfileClaimFixture {
	t.Helper()
	ctx, pool, _, _, _, signing, base := oneTapNativeCallbackFixtureWithStart(t)
	config, operator, key, register := withOneTapRetirementAuthority(t, ctx, pool, base)
	popup, err := NewOneTapStartService(pool, config)
	if err != nil {
		t.Fatal("a Google popup start could not select the provider epoch", err)
	}
	// The signed-assertion profile refuses a Google-accounts provider, so it
	// names the same provider ID, version and client through a generic OIDC
	// provider: the selected binding, and so the stored flows, are identical.
	profile := config.Provider.Profile()
	generic, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: profile.ID, Version: profile.Version, Issuer: profile.Issuer,
		AuthorizationEndpoint: profile.AuthorizationEndpoint, TokenEndpoint: profile.TokenEndpoint, RedirectURI: profile.RedirectURI,
		ClientID: profile.ClientID, ClientSecret: []byte("test-only-client-secret"), ClientAuthentication: profile.ClientAuthentication,
		Scopes: profile.Scopes, Algorithms: profile.Algorithms, Clock: config.Issuance.Clock, Timeout: time.Second,
		KeySet: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&signing.PublicKey}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(generic.Close)
	assertionConfig := config
	assertionConfig.Provider = generic
	assertion, err := NewAssertionOneTapStartService(pool, assertionConfig)
	if err != nil {
		t.Fatal("a signed-assertion start for the same provider client could not be composed", err)
	}
	if assertion.selected != popup.selected {
		t.Fatal("the two popup profiles do not share one selected provider binding")
	}
	return oneTapProfileClaimFixture{ctx: ctx, pool: pool, config: config, popup: popup, assertion: assertion, operator: operator, key: key, register: register}
}

func (f oneTapProfileClaimFixture) claim(t *testing.T) *string {
	t.Helper()
	var claimed *string
	if err := f.pool.Raw().QueryRow(f.ctx, `SELECT onetap_popup_profile FROM `+f.config.Schema+`.provider_authorities WHERE tenant_id=$1 AND provider_id=$2`,
		string(f.key.TenantID), f.key.ProviderID).Scan(&claimed); err != nil {
		t.Fatal(err)
	}
	return claimed
}

func (f oneTapProfileClaimFixture) start(t *testing.T, s *OneTapStartService, name string) (identity.PreAuthTransactionID, error) {
	t.Helper()
	_, request := oneTapStartIntegrationRequest(t, name)
	result, err := s.Start(f.ctx, request)
	flow, ok := result.Browser()
	if err != nil || !ok {
		return "", err
	}
	return flow.FlowID, nil
}

// The first popup start claims an unclaimed provider authority for its
// credential profile; the other popup profile is then refused with the typed
// Forbidden before any command is reserved, and the claim never changes.
func TestOneTapProviderProfileClaimRefusesTheOtherPopupProfile(t *testing.T) {
	f := newOneTapProfileClaimFixture(t)
	if claimed := f.claim(t); claimed != nil {
		t.Fatal("a registered provider authority started claimed", *claimed)
	}
	if _, err := f.start(t, f.popup, "claim-google-first"); err != nil {
		t.Fatal("the first popup start did not issue", err)
	}
	if claimed := f.claim(t); claimed == nil || *claimed != "google" {
		t.Fatal("the first popup start did not claim its profile")
	}
	var journals int
	count := func() int {
		t.Helper()
		var n int
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1`, string(f.config.TenantID)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	journals = count()
	_, err := f.start(t, f.assertion, "claim-assertion-refused")
	var claimed OneTapProviderProfileClaimedError
	var forbidden identity.ForbiddenError
	if !errors.As(err, &claimed) || !errors.As(err, &forbidden) {
		t.Fatal("the other popup profile was not refused as claimed", err)
	}
	if after := count(); after != journals {
		t.Fatal("the claimed refusal reserved a command", journals, after)
	}
	if _, err := f.start(t, f.popup, "claim-google-again"); err != nil {
		t.Fatal("the claiming profile was refused", err)
	}
	if c := f.claim(t); c == nil || *c != "google" {
		t.Fatal("the claim changed")
	}
}

// Two popup profiles racing to claim an unclaimed authority cannot both win:
// exactly one start commits and the claim names its profile. The loser is
// refused inside Work, which the kernel answers as Unavailable with nothing
// committed; its retry meets the definite pre-reservation refusal.
func TestOneTapProviderProfileClaimConcurrentFirstClaimsOneWins(t *testing.T) {
	f := newOneTapProfileClaimFixture(t)
	type outcome struct {
		service *OneTapStartService
		result  OneTapStartResult
		err     error
	}
	results := make([]outcome, 2)
	var wg sync.WaitGroup
	release := make(chan struct{})
	for i, s := range []*OneTapStartService{f.popup, f.assertion} {
		_, request := oneTapStartIntegrationRequest(t, "claim-race-"+s.oneTapPopupProfile())
		wg.Add(1)
		go func(i int, s *OneTapStartService) {
			defer wg.Done()
			<-release
			result, err := s.Start(f.ctx, request)
			results[i] = outcome{service: s, result: result, err: err}
		}(i, s)
	}
	close(release)
	wg.Wait()
	var winner, loser *OneTapStartService
	for _, r := range results {
		var claimed OneTapProviderProfileClaimedError
		var unavailable identity.UnavailableError
		switch {
		case r.err == nil && r.result.Outcome == identity.CommitOutcomeCommitted:
			winner = r.service
		case errors.As(r.err, &claimed) || errors.As(r.err, &unavailable) && r.result.Outcome != identity.CommitOutcomeCommitted:
			// Either the pre-check saw the winner's claim, or the in-Work
			// backstop refused it with nothing committed.
			loser = r.service
		default:
			t.Fatal("a racing start answered something other than commit, the claim refusal or uncommitted Unavailable", r.service.oneTapPopupProfile(), r.result.Outcome, r.err)
		}
	}
	if winner == nil || loser == nil {
		t.Fatal("racing first claims did not produce exactly one winner")
	}
	if c := f.claim(t); c == nil || *c != winner.oneTapPopupProfile() {
		t.Fatal("the claim does not name the winning profile", winner.oneTapPopupProfile())
	}
	_, err := f.start(t, loser, "claim-race-retry")
	var claimed OneTapProviderProfileClaimedError
	if !errors.As(err, &claimed) {
		t.Fatal("the losing profile's retry was not refused definitely", err)
	}
}

// A database already holding both popup profiles' flows, from before the
// claim, drains per profile: each profile's drain retires only its own flows
// and holds the other's, whose custody it cannot open, and both drains
// together retire all.
func TestOneTapProviderProfileDrainsRetireOnlyTheirOwnFlows(t *testing.T) {
	f := newOneTapProfileClaimFixture(t)
	reset := func() {
		t.Helper()
		if _, err := f.pool.Raw().Exec(f.ctx, `UPDATE `+f.config.Schema+`.provider_authorities SET onetap_popup_profile=NULL WHERE tenant_id=$1 AND provider_id=$2`,
			string(f.key.TenantID), f.key.ProviderID); err != nil {
			t.Fatal(err)
		}
	}
	google, err := f.start(t, f.popup, "mixed-google")
	if err != nil {
		t.Fatal(err)
	}
	reset() // model a database from before the claim existed
	signed, err := f.start(t, f.assertion, "mixed-assertion")
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := f.operator.ApplyDisableCascade(f.ctx, ProviderAuthorityChange{Key: f.key, ExpectedVersion: 11,
		Next: ProviderAuthorityState{Version: 12, ProfileVersion: f.register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	request := OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: oneTapRetirementDiscoveryMaxScan}
	erased := func(flow identity.PreAuthTransactionID) bool {
		t.Helper()
		var gone bool
		if err := f.pool.Raw().QueryRow(f.ctx, `SELECT erased_at IS NOT NULL FROM `+f.config.Schema+`.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$2`,
			string(f.config.TenantID), mustOneTapRetirementBytes(t, string(flow))).Scan(&gone); err != nil {
			t.Fatal(err)
		}
		return gone
	}
	// drainAll runs one profile's drain to exhaustion. Custody the envelope
	// cannot open, the other profile's flow here, is the existing held case:
	// it is named, skipped by passing its FlowID as the cursor, and retained.
	drainAll := func(s *OneTapStartService) (held []identity.PreAuthTransactionID) {
		t.Helper()
		r := request
		for step := 0; step < 8; step++ {
			progress, err := s.DrainDisabledProviderOrigins(f.ctx, f.operator, r)
			var h OneTapRetirementHeldError
			switch {
			case errors.As(err, &h):
				if progress.AfterFlowID != r.AfterFlowID {
					t.Fatal("a held Step moved the cursor")
				}
				held = append(held, h.Target.FlowID)
				r.AfterFlowID = h.Target.FlowID
				continue
			case err != nil:
				t.Fatal("drain step failed", err)
			}
			if len(progress.Refused) != 0 {
				t.Fatal("a cross-profile flow was reported refused instead of held", progress.Refused)
			}
			if progress.Exhausted {
				return held
			}
			r.AfterFlowID = progress.AfterFlowID
		}
		t.Fatal("the drain did not exhaust")
		return nil
	}
	// A held Step reports no counts for targets it already retired, so the
	// erased custody, not the counts, is the oracle.
	held := drainAll(f.popup)
	if len(held) != 1 || held[0] != signed || !erased(google) || erased(signed) {
		t.Fatal("the Google drain must retire its own flow and hold the other profile's", held, "google", google, "signed", signed)
	}
	held = drainAll(f.assertion)
	if len(held) != 0 || !erased(google) || !erased(signed) {
		t.Fatal("the assertion drain must retire the remaining flow, so both together retire all", held)
	}
}

// Two concurrent first starts of the same popup profile on an unclaimed
// authority both proceed: the losing claim matches nothing, and its re-read
// finds its own profile.
func TestOneTapProviderProfileClaimSameProfileRaceBothProceed(t *testing.T) {
	f := newOneTapProfileClaimFixture(t)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	release := make(chan struct{})
	for i := range errs {
		_, request := oneTapStartIntegrationRequest(t, "claim-same-race-"+string(rune('a'+i)))
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-release
			result, err := f.popup.Start(f.ctx, request)
			if _, ok := result.Browser(); err == nil && !ok {
				err = errors.New("no browser custody")
			}
			errs[i] = err
		}(i)
	}
	close(release)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatal("a same-profile racing first start was refused", i, err)
		}
	}
	if c := f.claim(t); c == nil || *c != "google" {
		t.Fatal("the same-profile race did not leave its claim")
	}
}
