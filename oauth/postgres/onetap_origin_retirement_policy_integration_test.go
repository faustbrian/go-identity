//go:build integration

package postgres

import (
	"encoding/base64"
	"errors"
	"fmt"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
)

// A provider disable must retire flows this service issued under an earlier
// version of its policy. A later version belongs to a newer rollout and is
// counted, not retired; another policy is not this service's at all.
func TestOneTapRetirementAdmitsEarlierPolicyVersions(t *testing.T) {
	f := newOneTapRetirementFixture(t)
	ctx, pool, config, start, operator := f.ctx, f.pool, f.config, f.start, f.operator
	issueUnder := func(t *testing.T, name, policy string, version uint64) identity.PreAuthTransactionID {
		t.Helper()
		other := withOneTapIssuancePolicy(t, config, policy, version)
		service, err := NewAssertionOneTapStartService(pool, other)
		if err != nil {
			t.Fatal(err)
		}
		_, request := oneTapStartIntegrationRequest(t, name)
		result, err := service.Start(ctx, request)
		flow, ok := result.Browser()
		if err != nil || !ok {
			t.Fatal("the original did not issue under its policy", name, err)
		}
		return flow.FlowID
	}
	current := config.Issuance.PolicyVersion
	if derived, err := start.profileAt(current); err != nil || derived != start.profile {
		t.Fatal("the derived current-version profile is not the service profile", err)
	}
	older := issueUnder(t, "policy-older", config.Issuance.PolicyID, current-1)
	newer := issueUnder(t, "policy-newer", config.Issuance.PolicyID, current+1)
	foreign := issueUnder(t, "policy-foreign", config.Issuance.PolicyID+"-other", current)
	_, live, _, _ := f.startOriginal(t, "policy-current")
	disabled, err := operator.ApplyDisableCascade(ctx, ProviderAuthorityChange{Key: f.key, ExpectedVersion: 11,
		Next: ProviderAuthorityState{Version: 12, ProfileVersion: f.register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}, 0)
	if err != nil {
		t.Fatal("commit the authoritative provider-disable generation", err)
	}
	request := OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: oneTapRetirementDiscoveryMaxScan}
	page, err := start.ListDisabledProviderOrigins(ctx, operator, request)
	if err != nil {
		t.Fatal(err)
	}
	listed := map[identity.PreAuthTransactionID]OneTapRetirementOrigin{}
	for _, o := range page.Origins {
		listed[o.FlowID] = o
	}
	if _, ok := listed[older]; !ok || len(listed) != 2 || page.NewerPolicy != 1 {
		t.Fatal("discovery must list the earlier and current versions and count only the newer one", len(listed), page.NewerPolicy)
	}
	if _, ok := listed[live]; !ok {
		t.Fatal("discovery lost the current-version original")
	}
	// The newer version's exact original is refused by retirement itself.
	var newerOrigin []byte
	if err := pool.Raw().QueryRow(ctx, `SELECT origin_command_id FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$2`,
		string(config.TenantID), mustOneTapRetirementBytes(t, string(newer))).Scan(&newerOrigin); err != nil {
		t.Fatal(err)
	}
	var forbidden identity.ForbiddenError
	if _, err := start.RetireDisabledProviderOrigin(ctx, operator, OneTapOriginRetirementRequest{CommandID: providerAuthorityCommand(t), OriginCommandID: identity.CommandID(base64.RawURLEncoding.EncodeToString(newerOrigin)),
		FlowID: newer, SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID}); !errors.As(err, &forbidden) {
		t.Fatal("a newer policy version's original was retired by an older rollout", err)
	}
	progress, err := start.DrainDisabledProviderOrigins(ctx, operator, request)
	if err != nil || !progress.Exhausted || progress.Retired != 2 || progress.Settled != 0 || len(progress.Refused) != 0 || progress.NewerPolicy != 1 {
		t.Fatal("the drain did not retire the earlier and current versions and count the newer one", progress, err, oneTapHeldCause(err))
	}
	erased := func(flow identity.PreAuthTransactionID) (bool, bool) {
		t.Helper()
		var consumed, gone bool
		if err := pool.Raw().QueryRow(ctx, `SELECT
 (SELECT state='consumed' FROM onetap_sessions.preauth_transactions WHERE tenant_id=$1 AND flow_id=$2),
 (SELECT erased_at IS NOT NULL AND proof_ciphertext IS NULL FROM onetap_oauth.onetap_callback_grants WHERE tenant_id=$1 AND flow_id=$3)`,
			string(config.TenantID), string(flow), mustOneTapRetirementBytes(t, string(flow))).Scan(&consumed, &gone); err != nil {
			t.Fatal(err)
		}
		return consumed, gone
	}
	for _, flow := range []identity.PreAuthTransactionID{older, live} {
		if consumed, gone := erased(flow); !consumed || !gone {
			t.Fatal("an admitted original kept its flow or sealed custody", flow, consumed, gone)
		}
	}
	for _, flow := range []identity.PreAuthTransactionID{newer, foreign} {
		if consumed, gone := erased(flow); consumed || gone {
			t.Fatal("a refused original was retired", flow, consumed, gone)
		}
	}
	again, err := start.DrainDisabledProviderOrigins(ctx, operator, request)
	if err != nil || again.Retired != 0 || again.NewerPolicy != 1 {
		t.Fatal("a rerun retired again or lost the newer count", again, err)
	}
}

// A link owner retires its user's link flow started under an earlier version of
// its policy, naming that user, and counts a later version without retiring it.
func TestOneTapLinkRetirementAdmitsEarlierPolicyVersions(t *testing.T) {
	f, operator, key, register := oneTapLinkRetirementFixture(t)
	ctx := f.ctx
	startUnder := func(t *testing.T, name string, version uint64) identity.PreAuthTransactionID {
		t.Helper()
		c := withOneTapIssuancePolicy(t, f.start, f.start.Issuance.PolicyID, version)
		link, err := NewAssertionOneTapLinkStartService(f.pool, oneTapLinkStartConfig(c, f.completion))
		if err != nil {
			t.Fatal(err)
		}
		result, err := link.StartLink(ctx, f.request(t, name))
		flow, ok := result.Browser()
		if err != nil || !ok {
			t.Fatal("start the link flow under its policy", name, err)
		}
		return flow.FlowID
	}
	current := f.start.Issuance.PolicyVersion
	if derived, err := f.link.profileAt(current); err != nil || derived != f.link.profile {
		t.Fatal("the derived current-version link profile is not the service profile", err)
	}
	older := startUnder(t, "link-policy-older", current-1)
	newer := startUnder(t, "link-policy-newer", current+1)
	disabled, err := operator.ApplyDisableCascade(ctx, ProviderAuthorityChange{Key: key, ExpectedVersion: 11,
		Next: ProviderAuthorityState{Version: 12, ProfileVersion: register.Next.ProfileVersion}, CommandID: providerAuthorityCommand(t)}, 0)
	if err != nil {
		t.Fatal(err)
	}
	request := OneTapRetirementDiscoveryRequest{SourceCommandID: disabled.Disable.CommandID, CascadeID: disabled.CascadeID, ScanLimit: 32}
	page, err := f.link.ListDisabledProviderOrigins(ctx, operator, request)
	if err != nil || len(page.Origins) != 1 || page.Origins[0].FlowID != older || page.Origins[0].OriginUserID != oneTapLinkUser || page.NewerPolicy != 1 {
		t.Fatal("discovery must name the earlier link flow's user and count the newer one", page, err)
	}
	progress, err := f.link.DrainDisabledProviderOrigins(ctx, operator, request)
	if err != nil || progress.Retired != 1 || progress.NewerPolicy != 1 || len(progress.Refused) != 0 {
		t.Fatal("the drain did not retire the earlier link flow", progress, err, oneTapHeldCause(err))
	}
	if state, erased := oneTapLinkRetirementState(t, f, older); state != "consumed" || !erased {
		t.Fatal("the earlier link flow kept its flow or custody", state, erased)
	}
	if state, erased := oneTapLinkRetirementState(t, f, newer); state != "issued" || erased {
		t.Fatal("the newer link flow was retired", state, erased)
	}
}

// withOneTapIssuancePolicy models another rollout of the same deployment: the
// issuance policy, and the coordinator policies and authorization revision
// that must match its version.
func withOneTapIssuancePolicy(t *testing.T, c OneTapStartConfig, policy string, version uint64) OneTapStartConfig {
	t.Helper()
	snapshot, err := authorization.NewSnapshot(authorization.Revision(version), authorization.DenyOverrides,
		authorization.PolicyDefinition{ID: oneTapStartPolicy, Revision: authorization.Revision(version), Evaluator: oneTapRetirementApplicationPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	engine, err := authorization.NewEngine(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	service, err := authorization.NewDecisionService(engine)
	if err != nil {
		t.Fatal(err)
	}
	query, admission := *c.Coordinator.QueryPolicy, *c.Coordinator.AdmissionPolicy
	query.PolicyVersion, admission.PolicyVersion = version, version
	query.Authorization, admission.Authorization = service, service
	c.Coordinator.QueryPolicy, c.Coordinator.AdmissionPolicy = &query, &admission
	c.Issuance.PolicyID, c.Issuance.PolicyVersion = policy, version
	return c
}

// oneTapHeldCause names a held drain target and its cause for a failure report.
func oneTapHeldCause(err error) string {
	var held OneTapRetirementHeldError
	if !errors.As(err, &held) {
		return ""
	}
	causes := held.Unwrap()
	return fmt.Sprintf("held %s: %v", held.Target.FlowID, causes[len(causes)-1])
}
