//go:build integration

package postgres

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"
	"time"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	"github.com/faustbrian/go-identity/oauth/onetap"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// Every open original of a disabled provider must reach retired or settled
// through the drain alone, across pages, and a rerun must change nothing.
func TestOneTapRetirementDrainRetiresOrSettlesEveryDisabledOrigin(t *testing.T) {
	f := newOneTapRetirementFixture(t)
	ctx, pool, config, start, operator := f.ctx, f.pool, f.config, f.start, f.operator
	type original struct {
		flow    identity.PreAuthTransactionID
		settles bool
	}
	var originals []original
	for i, state := range []string{"pending", "pending", "reserved", "consumed", "pending"} {
		_, flow, record, binding := f.startOriginal(t, "drain-"+state+"-"+string(rune('a'+i)))
		if state != "pending" {
			callback, err := oneTapCallbackBinding(binding)
			if err != nil {
				t.Fatal(err)
			}
			use := sessionpg.PreAuthUse{Command: callback, Fingerprint: [32]byte{byte(50 + i)}, Generation: 1}
			tx, err := pool.Raw().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if err := sessionpg.ReserveAssertionOneTapPreAuth(ctx, oneTapRetirementTestTx{tx}, config.Session, record, start.selected, use); err != nil {
				t.Fatal(err)
			}
			if state == "consumed" {
				if err := sessionpg.FinalizeAssertionOneTapPreAuth(ctx, oneTapRetirementTestTx{tx}, config.Session, record, start.selected, use); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		originals = append(originals, original{flow: flow, settles: state == "consumed"})
	}
	// Another provider's One Tap service shares the custody schema and tenant.
	foreignConfig := config
	foreignConfig.ProviderAuthority = nil
	foreignKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	foreignProvider, err := oauth.NewOIDCProvider(oauth.OIDCConfig{ID: "other-issuer", Version: 3, Issuer: "https://other-issuer.example",
		AuthorizationEndpoint: "https://other-issuer.example/authorize", TokenEndpoint: "https://other-issuer.example/token", RedirectURI: oneTapStartOrigin + "/other/callback",
		ClientID: "onetap-other-client", ClientSecret: []byte("test-only-client-secret"), ClientAuthentication: oauth.ClientSecretPost,
		Scopes: []string{"openid", "email", "profile"}, Algorithms: []string{"RS256"}, Clock: config.Issuance.Clock, Timeout: time.Second,
		KeySet: &coreoidc.StaticKeySet{PublicKeys: []crypto.PublicKey{&foreignKey.PublicKey}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(foreignProvider.Close)
	foreignConfig.Provider = foreignProvider
	foreignStart, err := NewAssertionOneTapStartService(pool, foreignConfig)
	if err != nil {
		t.Fatal(err)
	}
	_, foreignRequest := oneTapStartIntegrationRequest(t, "drain-foreign-provider")
	foreignResult, err := foreignStart.Start(ctx, foreignRequest)
	foreignFlow, ok := foreignResult.Browser()
	if err != nil || !ok {
		t.Fatal("foreign provider did not issue", err)
	}
	disabled, err := operator.ApplyDisableCascade(ctx, ProviderAuthorityChange{Key: f.key, ExpectedVersion: 11,
		Next: ProviderAuthorityState{Version: 12, ProfileVersion: f.register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}, 0)
	if err != nil {
		t.Fatal("commit the authoritative provider-disable generation", err)
	}
	request := OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: 2}
	for _, limit := range []uint16{0, oneTapRetirementDiscoveryMaxScan + 1} {
		bad := request
		bad.ScanLimit = limit
		if _, err := start.DrainDisabledProviderOrigins(ctx, operator, bad); err == nil {
			t.Fatal("unbounded scan was admitted", limit)
		}
	}
	foreign := request
	if foreign.CascadeID, err = identity.NewCascadeID(); err != nil {
		t.Fatal(err)
	}
	if _, err := start.DrainDisabledProviderOrigins(ctx, operator, foreign); err == nil {
		t.Fatal("a foreign cascade discovered originals")
	}
	drain := func(t *testing.T) (retired, settled uint64) {
		t.Helper()
		r := request
		for step := 0; ; step++ {
			if step > 2*len(originals) {
				t.Fatal("drain did not exhaust its bounded traversal")
			}
			progress, err := start.DrainDisabledProviderOrigins(ctx, operator, r)
			if err != nil {
				t.Fatal("drain step failed", err)
			}
			retired, settled = retired+progress.Retired, settled+progress.Settled
			if progress.Exhausted {
				return retired, settled
			}
			if progress.AfterFlowID == "" || progress.AfterFlowID == r.AfterFlowID {
				t.Fatal("drain cursor did not advance")
			}
			r.AfterFlowID = progress.AfterFlowID
		}
	}
	retired, settled := drain(t)
	if retired != 4 || settled != 1 {
		t.Fatal("drain did not retire every open original and settle the consumed one", retired, settled)
	}
	for _, o := range originals {
		var consumed, erased bool
		raw := mustOneTapRetirementBytes(t, string(o.flow))
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='consumed' FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2),
 (SELECT erased_at IS NOT NULL FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$3)`,
			string(config.TenantID), string(o.flow), raw).Scan(&consumed, &erased); err != nil {
			t.Fatal(err)
		}
		if !consumed || erased == o.settles {
			t.Fatal("an original was neither retired nor settled", o.flow, consumed, erased)
		}
	}
	retired, settled = drain(t)
	if retired != 0 || settled != 1 {
		t.Fatal("a rerun retired again or lost the settled original", retired, settled)
	}
	var foreignLive bool
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='issued' FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2)
 AND (SELECT erased_at IS NULL FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$3)`,
		string(config.TenantID), string(foreignFlow.FlowID), mustOneTapRetirementBytes(t, string(foreignFlow.FlowID))).Scan(&foreignLive); err != nil || !foreignLive {
		t.Fatal("the drain touched another provider's original", err)
	}
	var journals int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.oauth.onetap-origin-retire' AND state='committed'`,
		string(config.TenantID)).Scan(&journals); err != nil || journals != 4 {
		t.Fatal("drain duplicated or lost successful checkpoints", journals, err)
	}
}

// A flow retirement permanently refuses must not hold the cursor, and flows
// of a sibling origin sharing the provider binding are not targets at all.
// An uncertain outcome mid-page holds the cursor until a rerun converges.
func TestOneTapRetirementDrainReportsRefusalsAndHoldsOnlyUncertainCursors(t *testing.T) {
	f := newOneTapRetirementFixture(t)
	ctx, pool, config, start, operator := f.ctx, f.pool, f.config, f.start, f.operator
	sibling := config
	sibling.ProviderAuthority = nil
	sibling.Issuance.Origin = "https://sibling.example"
	siblingStart, err := NewAssertionOneTapStartService(pool, sibling)
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := oneTapStartIntegrationRequest(t, "drain-sibling-origin")
	spec.Origin = sibling.Issuance.Origin
	siblingRequest, err := onetap.NewBrowserStartRequest(spec)
	if err != nil {
		t.Fatal(err)
	}
	siblingResult, err := siblingStart.Start(ctx, siblingRequest)
	siblingFlow, ok := siblingResult.Browser()
	if err != nil || !ok {
		t.Fatal("sibling origin did not issue", err)
	}
	type original struct {
		origin identity.CommandID
		flow   identity.PreAuthTransactionID
	}
	var originals []original
	for _, name := range []string{"drain-refused", "drain-first", "drain-second"} {
		origin, flow, _, _ := f.startOriginal(t, name)
		originals = append(originals, original{origin, flow})
	}
	refused := originals[0]
	// Corrupt sealed custody: every retirement of it is a definite denial.
	if _, err := pool.Raw().Exec(ctx, `UPDATE onetap_oauth.onetap_callback_grants SET proof_ciphertext=decode(repeat('00',64),'hex') WHERE tenant_id=$1 AND flow_id=$2`,
		string(config.TenantID), mustOneTapRetirementBytes(t, string(refused.flow))); err != nil {
		t.Fatal(err)
	}
	disabled, err := operator.ApplyDisableCascade(ctx, ProviderAuthorityChange{Key: f.key, ExpectedVersion: 11,
		Next: ProviderAuthorityState{Version: 12, ProfileVersion: f.register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	request := OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: oneTapRetirementDiscoveryMaxScan}
	page, err := start.ListDisabledProviderOrigins(ctx, operator, request)
	if err != nil || len(page.Origins) != 3 || page.NextAfterFlowID != "" {
		t.Fatal("discovery offered a sibling-origin flow or lost an original", len(page.Origins), err)
	}
	// Hold the capability of the later of the two healthy targets so its
	// retirement cannot finish in this Step, after the earlier one retired.
	healthy := originals[1:]
	if bytes.Compare(mustOneTapRetirementBytes(t, string(healthy[0].flow)), mustOneTapRetirementBytes(t, string(healthy[1].flow))) > 0 {
		healthy[0], healthy[1] = healthy[1], healthy[0]
	}
	blocker, err := pool.Raw().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var held int
	if err := blocker.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM public.capability_identity_one_use WHERE tenant_id=$1 AND origin_command_id=$2 AND purpose='identity.oauth.onetap-callback' FOR UPDATE) c`,
		string(config.TenantID), string(healthy[1].origin)).Scan(&held); err != nil || held != 1 {
		t.Fatal("hold the later target's capability", held, err)
	}
	interrupted, err := start.DrainDisabledProviderOrigins(ctx, operator, request)
	if err == nil || interrupted.AfterFlowID != request.AfterFlowID || interrupted.Exhausted || len(interrupted.Refused) != 0 {
		t.Fatal("an uncertain outcome mid-page advanced the cursor", interrupted, err)
	}
	var earlierRetired bool
	if err := pool.Raw().QueryRow(ctx, `SELECT state='consumed' FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`,
		string(config.TenantID), string(healthy[0].flow)).Scan(&earlierRetired); err != nil || !earlierRetired {
		t.Fatal("the interrupted Step did not retire the earlier target", err)
	}
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// The rerun replays the same page. The earlier target's custody is erased,
	// so it is no longer offered and changes nothing; the held one retires.
	progress, err := start.DrainDisabledProviderOrigins(ctx, operator, request)
	if err != nil || !progress.Exhausted || progress.Retired != 1 || progress.Settled != 0 || len(progress.Refused) != 1 || progress.Refused[0] != (OneTapRetirementOrigin{OriginCommandID: refused.origin, FlowID: refused.flow}) {
		t.Fatal("rerun did not retire the held target and report the refusal", progress, err)
	}
	var journals int
	if err := pool.Raw().QueryRow(ctx, `SELECT count(*) FROM identity.commands WHERE tenant_id=$1 AND purpose='identity.oauth.onetap-origin-retire' AND state='committed'`,
		string(config.TenantID)).Scan(&journals); err != nil || journals != 2 {
		t.Fatal("the replayed page duplicated or lost a retirement", journals, err)
	}
	var refusedLive, siblingLive bool
	if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='issued' FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2),
 (SELECT state='issued' FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$3)`,
		string(config.TenantID), string(refused.flow), string(siblingFlow.FlowID)).Scan(&refusedLive, &siblingLive); err != nil || !refusedLive || !siblingLive {
		t.Fatal("a refused or sibling original was changed", err)
	}
	for _, o := range healthy {
		var consumed bool
		if err := pool.Raw().QueryRow(ctx, `SELECT state='consumed' FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`,
			string(config.TenantID), string(o.flow)).Scan(&consumed); err != nil || !consumed {
			t.Fatal("a healthy original was not retired", err)
		}
	}
}

// A transient failure inside retirement is journaled NotCommitted by the
// kernel, yet must hold the cursor and refuse nothing; the drain converges
// once the dependency recovers.
func TestOneTapRetirementDrainHoldsCursorOnTransientEnvelopeFailure(t *testing.T) {
	f := newOneTapRetirementFixture(t)
	ctx, pool, config, start, operator := f.ctx, f.pool, f.config, f.start, f.operator
	var flows []identity.PreAuthTransactionID
	for _, name := range []string{"drain-transient-a", "drain-transient-b"} {
		_, flow, _, _ := f.startOriginal(t, name)
		flows = append(flows, flow)
	}
	disabled, err := operator.ApplyDisableCascade(ctx, ProviderAuthorityChange{Key: f.key, ExpectedVersion: 11,
		Next: ProviderAuthorityState{Version: 12, ProfileVersion: f.register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	request := OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: oneTapRetirementDiscoveryMaxScan}
	// The same service, but its envelope key provider no longer holds the key
	// the custody was sealed with: every unseal is a provider failure.
	outage := config
	outage.CurrentEnvelopeKey, outage.EnvelopeKeys = "replacement", map[string][]byte{"replacement": bytes.Repeat([]byte{91}, 32)}
	degraded, err := NewAssertionOneTapStartService(pool, outage)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		progress, err := degraded.DrainDisabledProviderOrigins(ctx, operator, request)
		var unavailable identity.UnavailableError
		var held OneTapRetirementHeldError
		if !errors.As(err, &unavailable) || !errors.As(err, &held) || held.Target.FlowID == "" || progress.AfterFlowID != request.AfterFlowID || progress.Exhausted || len(progress.Refused) != 0 || progress.Retired != 0 {
			t.Fatal("a transient envelope failure advanced the cursor or refused an original", progress, err)
		}
	}
	for _, flow := range flows {
		var live bool
		if err := pool.Raw().QueryRow(ctx, `SELECT state='issued' FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2`,
			string(config.TenantID), string(flow)).Scan(&live); err != nil || !live {
			t.Fatal("a transient failure changed an original", err)
		}
	}
	progress, err := start.DrainDisabledProviderOrigins(ctx, operator, request)
	if err != nil || !progress.Exhausted || progress.Retired != 2 || len(progress.Refused) != 0 {
		t.Fatal("the recovered drain did not retire every original", progress, err)
	}
}

// A permanent mismatch holds the same original on every retry. The hold names
// it, and the operator skips it by resuming after its flow.
func TestOneTapRetirementDrainNamesHeldOriginalAndSkipsIt(t *testing.T) {
	f := newOneTapRetirementFixture(t)
	ctx, pool, config, start, operator := f.ctx, f.pool, f.config, f.start, f.operator
	var originals []OneTapRetirementOrigin
	for _, name := range []string{"drain-held-a", "drain-held-b"} {
		origin, flow, _, _ := f.startOriginal(t, name)
		originals = append(originals, OneTapRetirementOrigin{OriginCommandID: origin, FlowID: flow})
	}
	if bytes.Compare(mustOneTapRetirementBytes(t, string(originals[0].FlowID)), mustOneTapRetirementBytes(t, string(originals[1].FlowID))) > 0 {
		originals[0], originals[1] = originals[1], originals[0]
	}
	disabled, err := operator.ApplyDisableCascade(ctx, ProviderAuthorityChange{Key: f.key, ExpectedVersion: 11,
		Next: ProviderAuthorityState{Version: 12, ProfileVersion: f.register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Reconfigure the service after sealing: its profile no longer matches the
	// encryption context every original was sealed under.
	changed := config
	changed.ConfigurationID += "-changed"
	reconfigured, err := NewAssertionOneTapStartService(pool, changed)
	if err != nil {
		t.Fatal(err)
	}
	request := OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: 1}
	for range 2 {
		progress, err := reconfigured.DrainDisabledProviderOrigins(ctx, operator, request)
		var held OneTapRetirementHeldError
		var unavailable identity.UnavailableError
		if !errors.As(err, &held) || !errors.As(err, &unavailable) || held.Target != originals[0] || progress.AfterFlowID != request.AfterFlowID || len(progress.Refused) != 0 {
			t.Fatal("the hold did not name the same first original with the cursor unchanged", progress, err)
		}
	}
	request.AfterFlowID = originals[0].FlowID
	progress, err := reconfigured.DrainDisabledProviderOrigins(ctx, operator, request)
	var held OneTapRetirementHeldError
	if !errors.As(err, &held) || held.Target != originals[1] {
		t.Fatal("resuming after the held flow did not move to the next original", progress, err)
	}
	// The original service still retires both, which proves the hold was the
	// reconfiguration and that skipping changed nothing.
	request.AfterFlowID = ""
	request.ScanLimit = oneTapRetirementDiscoveryMaxScan
	progress, err = start.DrainDisabledProviderOrigins(ctx, operator, request)
	if err != nil || progress.Retired != 2 || !progress.Exhausted {
		t.Fatal("the original configuration could not retire the held originals", progress, err)
	}
}
