//go:build integration

package postgres

import (
	"context"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

func TestProxyProductionCompromiseRetiresBothActualOriginsBeforeAcknowledging(t *testing.T) {
	production, preview, request, _, _ := newProxyPreviewProviderAuthorityHandoff(t, selectProxyGlobalProfile(t))
	pair, err := NewProxyGlobalCompromisePair(production.start, preview.service, preview.config.ProductionAuthority.pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []kernel.OAuthProxyRetirementKind{kernel.OAuthProxyRetireProduction, kernel.OAuthProxyRetirePreview} {
		pool, schema := production.pool, production.forward.config.Schema
		if kind == kernel.OAuthProxyRetirePreview {
			pool, schema = preview.pool, preview.completion.start.config.Schema
		}
		proxyRetirementDiscoveryInstall(t, production.ctx, pool, schema, kind)
		proxyCustodyFenceInstall(t, production.ctx, pool, ProxyRetirementDrainMigrationSource{Schema: schema, Version: 100})
	}
	result := advanceProxyProductionGlobalAuthority(t, production, pair.Contract())
	scope := kernel.OAuthProxyGlobalConsumerScope{AuthorityID: production.forward.config.GlobalAuthorityID, CascadeID: result.GlobalAuthorityAdvance.CascadeID, SourceCommandID: result.Binding.CommandID}
	wrongPair := *pair
	wrongPair.contract.Fingerprint[0] ^= 1
	if _, err := wrongPair.Acknowledge(production.ctx, scope); err == nil {
		t.Fatal("a different frozen pair claimed the original consumer")
	}
	freshFlow, freshCookie := preview.issueBrowser(t, production.request.Remember)
	freshRequest := freshProxyProviderEpochRequest(t, production.request)
	freshRequest.TransactionID = freshFlow
	fresh, err := production.start.Start(production.ctx, freshRequest)
	if err != nil {
		t.Fatal("fresh post-compromise native Start failed", err)
	}
	freshBinding, ok := fresh.Binding()
	if !ok || freshBinding.ProductionGlobalVersion != 2 {
		t.Fatal("fresh Start did not retain the new production epoch")
	}
	if err := preview.service.Bind(preview.ctx, ProxyPreviewBindRequest{Binding: freshBinding, FlowCookie: freshCookie, Origin: production.target.Origin, Network: "192.0.2.21", Device: "new-global-browser"}); err != nil {
		t.Fatal("fresh globally bound preview failed", err)
	}
	freshProduction := proxyGlobalCustodySnapshot(t, production.pool, production.ctx, "proxy_transactions", "transaction_id", string(freshFlow))
	freshPreview := proxyGlobalCustodySnapshot(t, preview.pool, preview.ctx, "proxy_preview_bindings", "flow_id", string(freshFlow))
	if _, err := pair.Acknowledge(production.ctx, scope); err == nil {
		t.Fatal("acknowledged without either origin drained")
	}
	if _, err := pair.StepProduction(production.ctx, scope, 1); err == nil {
		t.Fatal("drained before in-flight bound writer deadlines elapsed")
	}
	// This finite real deadline is the selected native writer lifetime, not a
	// fake source timestamp or synthetic global epoch.
	time.Sleep(pair.settle + 10*time.Millisecond)
	var first ProxyRetirementDrainProgress
	for attempt := 0; attempt < 4 && !first.Exhausted; attempt++ {
		first, err = pair.StepProduction(production.ctx, scope, 1)
		if err != nil {
			t.Fatal("actual production origin did not drain", first, err)
		}
	}
	if !first.Exhausted || first.Retired != 1 {
		t.Fatal("bounded production traversal missed old custody", first)
	}
	if _, err := pair.Acknowledge(production.ctx, scope); err == nil {
		t.Fatal("production-only drain acknowledged undrained preview")
	}
	var second ProxyRetirementDrainProgress
	for attempt := 0; attempt < 4 && !second.Exhausted; attempt++ {
		second, err = pair.StepPreview(production.ctx, scope, 1)
		if err != nil {
			t.Fatal("actual preview origin did not drain", second, err)
		}
	}
	if !second.Exhausted || second.Retired != 1 {
		t.Fatal("bounded preview traversal missed old custody", second)
	}
	if proxyGlobalCustodySnapshot(t, production.pool, production.ctx, "proxy_transactions", "transaction_id", string(freshFlow)) != freshProduction || proxyGlobalCustodySnapshot(t, preview.pool, preview.ctx, "proxy_preview_bindings", "flow_id", string(freshFlow)) != freshPreview {
		t.Fatal("global cleanup changed newer original custody or grants")
	}
	ack, err := pair.Acknowledge(production.ctx, scope)
	if err != nil || ack.AcknowledgedAt.IsZero() || ack.Scope != scope {
		t.Fatal("both native origins did not acknowledge exact original consumer", err)
	}
	retry, err := pair.Acknowledge(production.ctx, scope)
	if err != nil || retry != ack {
		t.Fatal("ack retry did not read original outcome", err)
	}
	for _, tc := range []struct {
		name   string
		change func(*kernel.OAuthProxyGlobalConsumerScope)
	}{
		{"wrong authority", func(s *kernel.OAuthProxyGlobalConsumerScope) { s.AuthorityID = "other-deployment" }},
		{"wrong source", func(s *kernel.OAuthProxyGlobalConsumerScope) { s.SourceCommandID = providerAuthorityCommand(t) }},
		{"wrong cascade", func(s *kernel.OAuthProxyGlobalConsumerScope) { s.CascadeID = "AAAAAAAAAAAAAAAAAAAAAg" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wrong := scope
			tc.change(&wrong)
			if _, err := pair.Acknowledge(production.ctx, wrong); err == nil {
				t.Fatal("wrong original scope received acknowledgement")
			}
		})
	}
	var productionErased, previewErased, onlyProxyApplied bool
	if err := production.pool.Raw().QueryRow(production.ctx, `SELECT version=3 AND pkce_ciphertext IS NULL AND state_proof_ciphertext IS NULL AND handoff_ciphertext IS NULL FROM onetap_oauth.proxy_transactions WHERE transaction_id=$1`, string(request.FlowID)).Scan(&productionErased); err != nil || !productionErased {
		t.Fatal("production custody not erased", err)
	}
	if err := preview.pool.Raw().QueryRow(preview.ctx, `SELECT version=3 AND proof_ciphertext IS NULL FROM onetap_oauth.proxy_preview_bindings WHERE flow_id=$1`, string(request.FlowID)).Scan(&previewErased); err != nil || !previewErased {
		t.Fatal("preview grant custody not erased", err)
	}
	if err := production.pool.Raw().QueryRow(production.ctx, `SELECT count(*) FILTER(WHERE state='applied' AND consumer_id='identity/oauth/proxy')=1 AND count(*) FILTER(WHERE state='applied')=1 FROM identity.global_authority_consumers WHERE cascade_id=$1`, string(scope.CascadeID)).Scan(&onlyProxyApplied); err != nil || !onlyProxyApplied {
		t.Fatal("ack changed other global consumers", err)
	}
	denied, err := preview.service.Complete(preview.ctx, request)
	if err == nil {
		t.Fatal("retired original issued a session")
	}
	proxyPreviewSessionNoDelivery(t, denied)
	var noPreviewSession bool
	if err := preview.pool.Raw().QueryRow(preview.ctx, `SELECT (SELECT count(*)=0 FROM onetap_sessions.sessions) AND (SELECT count(*)=0 FROM onetap_sessions.families) AND (SELECT count(*)=0 FROM onetap_sessions.session_issuances) AND (SELECT count(*)=1 FROM identity.users) AND (SELECT count(*)=1 FROM identity.accounts) AND (SELECT count(*)=1 FROM public.capability_identity_one_use WHERE state='revoked' AND uses=0)`).Scan(&noPreviewSession); err != nil || !noPreviewSession {
		t.Fatal("global cleanup changed identity/session authority", err)
	}
	proxyPreviewProductionHasNoIdentity(t, production)
}

func proxyGlobalCustodySnapshot(t *testing.T, pool *database.Pool, ctx context.Context, table, column, flow string) string {
	t.Helper()
	var snapshot string
	statement := `SELECT jsonb_build_array(to_jsonb(p),(SELECT jsonb_agg(to_jsonb(g)) FROM public.capability_identity_one_use g WHERE g.subject_id=p.` + column + `))::text FROM onetap_oauth.` + table + ` p WHERE p.` + column + `=$1`
	if err := pool.Raw().QueryRow(ctx, statement, flow).Scan(&snapshot); err != nil {
		t.Fatal("read exact selected newer custody", err)
	}
	return snapshot
}

func TestProxyProductionCompromiseRejectsRetainedForeignAuthorityBeforeAcknowledging(t *testing.T) {
	production, preview, request, _, _ := newProxyPreviewProviderAuthorityHandoff(t, selectProxyGlobalProfile(t))
	providerAuthority := preview.service.authority
	foreignAuthority := production.forward.config.GlobalAuthorityID
	// Retain the genuine native Start/Bind/forwarded handoff under the previous
	// authority. Select another bootstrapped authority for the same target; do
	// not forge, reseal or reinterpret the persisted original or its envelope.
	const selectedAuthority = "replacement-production-authority"
	if _, err := production.pool.Raw().Exec(production.ctx, `INSERT INTO identity.global_authorities(authority_id,version) VALUES($1,1)`, selectedAuthority); err != nil {
		t.Fatal("bootstrap the separately selected production authority", err)
	}
	production.forward.config.GlobalAuthorityID = selectedAuthority
	reader, err := NewProxyProductionAuthority(providerAuthority.pool, oneTapStartTenant, production.forward.config.ProductionDeployment, selectedAuthority, time.Second)
	if err != nil || foreignAuthority == selectedAuthority {
		t.Fatal("select the distinct current production authority", err)
	}
	preview.config.ProductionAuthority = reader
	preview.service, err = NewProxyPreviewServiceWithProviderAuthority(preview.completion, preview.config, providerAuthority)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := NewProxyGlobalCompromisePair(production.start, preview.service, reader.pool)
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []kernel.OAuthProxyRetirementKind{kernel.OAuthProxyRetireProduction, kernel.OAuthProxyRetirePreview} {
		pool, schema := production.pool, production.forward.config.Schema
		if kind == kernel.OAuthProxyRetirePreview {
			pool, schema = preview.pool, preview.completion.start.config.Schema
		}
		proxyRetirementDiscoveryInstall(t, production.ctx, pool, schema, kind)
		proxyCustodyFenceInstall(t, production.ctx, pool, ProxyRetirementDrainMigrationSource{Schema: schema, Version: 100})
	}
	productionBefore := proxyGlobalCustodySnapshot(t, production.pool, production.ctx, "proxy_transactions", "transaction_id", string(request.FlowID))
	previewBefore := proxyGlobalCustodySnapshot(t, preview.pool, preview.ctx, "proxy_preview_bindings", "flow_id", string(request.FlowID))
	result := advanceProxyProductionGlobalAuthority(t, production, pair.Contract())
	scope := kernel.OAuthProxyGlobalConsumerScope{AuthorityID: selectedAuthority, CascadeID: result.GlobalAuthorityAdvance.CascadeID, SourceCommandID: result.Binding.CommandID}
	if _, err := pair.Acknowledge(production.ctx, scope); err == nil {
		t.Fatal("acknowledged without inspecting retained custody")
	}
	time.Sleep(pair.settle + 10*time.Millisecond)
	for _, origin := range []struct {
		name string
		step func(context.Context, kernel.OAuthProxyGlobalConsumerScope, uint16) (ProxyRetirementDrainProgress, error)
	}{{"production", pair.StepProduction}, {"preview", pair.StepPreview}} {
		progress, err := origin.step(production.ctx, scope, 1)
		if err == nil || progress.Exhausted || progress.Retired != 0 {
			t.Errorf("%s skipped valid retained custody from a foreign production authority", origin.name)
		}
	}
	if _, err := pair.Acknowledge(production.ctx, scope); err == nil {
		t.Error("acknowledged the selected authority while foreign-authority custody remained")
	}
	var pending bool
	if err := production.pool.Raw().QueryRow(production.ctx, `SELECT state='pending' AND acknowledged_at IS NULL FROM identity.global_authority_consumers WHERE cascade_id=$1 AND consumer_id='identity/oauth/proxy'`, string(scope.CascadeID)).Scan(&pending); err != nil || !pending {
		t.Error("foreign-authority custody did not keep the original consumer pending")
	}
	if proxyGlobalCustodySnapshot(t, production.pool, production.ctx, "proxy_transactions", "transaction_id", string(request.FlowID)) != productionBefore ||
		proxyGlobalCustodySnapshot(t, preview.pool, preview.ctx, "proxy_preview_bindings", "flow_id", string(request.FlowID)) != previewBefore {
		t.Error("foreign-authority custody or one-use grants were processed")
	}
	proxyPreviewSessionState(t, preview, request.FlowID, false)
	proxyPreviewProductionHasNoIdentity(t, production)
}
