//go:build integration

package postgres

import (
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
	sessionpg "github.com/faustbrian/go-identity/session/postgres"
)

// A redirect-mode start selects the provider epoch like a direct assertion:
// a provider disable fences new redirect starts and late callbacks, and the
// drain retires every open redirect original, erasing its sealed custody,
// while a popup flow of the same provider without that epoch is not this
// service's target.
func TestOneTapRedirectRetirementProviderDisableConsumesRedirectFlows(t *testing.T) {
	ctx, pool, _, _, completionConfig, signing, base := oneTapNativeCallbackFixtureWithStart(t)
	popupConfig := base
	config, operator, key, register := withOneTapRetirementAuthority(t, ctx, pool, oneTapRedirectStartConfig(base))
	redirect, err := NewOneTapRedirectStartService(pool, config)
	if err != nil {
		t.Fatal("a redirect start could not select the provider epoch", err)
	}
	if !redirect.providerEpochSelectable() {
		t.Fatal("the redirect profile did not report a selectable provider epoch")
	}
	completionConfig.HostedDomain = "workspace.example"
	completion, err := NewOneTapRedirectCompletionService(redirect, completionConfig)
	if err != nil {
		t.Fatal(err)
	}
	popup, err := NewOneTapStartService(pool, popupConfig)
	if err != nil {
		t.Fatal(err)
	}
	if popup.providerEpochSelectable() {
		t.Fatal("the popup Google profile reported a selectable provider epoch")
	}
	var flows []identity.PreAuthTransactionID
	for _, name := range []string{"redirect-retire-first", "redirect-retire-second"} {
		_, request := oneTapRedirectStartRequest(t, name)
		result, err := redirect.StartRedirect(ctx, request)
		browser, ok := result.RedirectBrowser()
		if err != nil || !ok {
			t.Fatal("the redirect start did not issue", name, err)
		}
		flows = append(flows, identity.PreAuthTransactionID(browser.Projection.State))
	}
	// A redirect original whose browser returns with a valid credential only
	// after the disable.
	_, pendingBrowser, pendingCallback := oneTapRedirectCallbackRequest(t, ctx, redirect, signing, "redirect-retire-late-callback")
	flows = append(flows, identity.PreAuthTransactionID(pendingBrowser.Projection.State))
	// Control: the same fixture's callback commits while the provider is
	// enabled, so the later refusal comes from the epoch fence alone.
	_, _, control := oneTapRedirectCallbackRequest(t, ctx, redirect, signing, "redirect-retire-control-callback")
	if result, err := completion.RedirectCallback(ctx, control); err != nil || result.Session.CommitOutcome != identity.CommitOutcomeCommitted {
		t.Fatal("the control redirect callback did not commit before the disable", result.Session.CommitOutcome, err)
	}
	_, popupRequest := oneTapStartIntegrationRequest(t, "redirect-retire-popup-sibling")
	popupResult, err := popup.Start(ctx, popupRequest)
	popupFlow, ok := popupResult.Browser()
	if err != nil || !ok {
		t.Fatal("the popup sibling did not issue", err)
	}
	disabled, err := operator.ApplyDisableCascade(ctx, ProviderAuthorityChange{Key: key, ExpectedVersion: 11,
		Next: ProviderAuthorityState{Version: 12, ProfileVersion: register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}, 0)
	if err != nil {
		t.Fatal("commit the provider-disable generation", err)
	}
	_, late := oneTapRedirectStartRequest(t, "redirect-retire-after-disable")
	var forbidden identity.ForbiddenError
	if _, err := redirect.StartRedirect(ctx, late); !errors.As(err, &forbidden) {
		t.Fatal("a disabled provider still issued a redirect start", err)
	}
	if result, err := completion.RedirectCallback(ctx, pendingCallback); !errors.As(err, &forbidden) || result.Session.CommitOutcome == identity.CommitOutcomeCommitted {
		t.Fatal("a disabled provider still completed a redirect callback", result.Session.CommitOutcome, err)
	}
	request := OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: oneTapRetirementDiscoveryMaxScan}
	page, err := redirect.ListDisabledProviderOrigins(ctx, operator, request)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[identity.PreAuthTransactionID]bool{}
	for _, o := range page.Origins {
		listed[o.FlowID] = true
	}
	if len(listed) != 3 || !listed[flows[0]] || !listed[flows[1]] || !listed[flows[2]] || listed[popupFlow.FlowID] {
		t.Fatal("discovery must list exactly the redirect originals", len(listed))
	}
	progress, err := redirect.DrainDisabledProviderOrigins(ctx, operator, request)
	if err != nil || !progress.Exhausted || progress.Retired != 3 || progress.Settled != 0 || len(progress.Refused) != 0 {
		t.Fatal("the drain did not retire every redirect original", progress, err, oneTapHeldCause(err))
	}
	state := func(flow identity.PreAuthTransactionID) (string, bool) {
		t.Helper()
		var s string
		var erased bool
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state FROM `+config.Session.Schema+`.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2),
 (SELECT erased_at IS NOT NULL AND proof_ciphertext IS NULL FROM `+config.Schema+`.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$3)`,
			string(config.TenantID), string(flow), mustOneTapRetirementBytes(t, string(flow))).Scan(&s, &erased); err != nil {
			t.Fatal(err)
		}
		return s, erased
	}
	for _, flow := range flows {
		if s, erased := state(flow); s != "consumed" || !erased {
			t.Fatal("a redirect original kept its flow or sealed custody", flow, s, erased)
		}
	}
	if s, erased := state(popupFlow.FlowID); s != "issued" || erased {
		t.Fatal("the drain touched the popup sibling", s, erased)
	}
	if _, err := sessionpg.ReadProviderPreAuth(ctx, pool.Raw(), config.Session, config.TenantID, flows[0], redirect.selected); err != nil {
		t.Fatal("the retired redirect original lost its record", err)
	}
	again, err := redirect.DrainDisabledProviderOrigins(ctx, operator, request)
	if err != nil || again.Retired != 0 || len(again.Refused) != 0 {
		t.Fatal("a rerun retired again", again, err)
	}
}
