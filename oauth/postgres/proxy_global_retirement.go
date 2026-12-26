package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/oauth"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// ProxyGlobalCompromisePair selects exactly one tenant/provider and its actual
// production and preview custody owners. Its Contract must be frozen under
// identity/oauth/proxy in the existing global-advance consumer manifest BEFORE
// the compromise. All writers must use the globally bound profile. Additional
// or historical deployments require a different complete consumer composition;
// this pair must not acknowledge their work. It borrows every selected resource.
type ProxyGlobalCompromisePair struct {
	production       *ProxyStartService
	preview          *ProxyPreviewService
	primary          *ProxyProductionAuthority
	owner            *database.Pool
	provider         string
	contract         kernel.StatusConsumerContract
	duration, settle time.Duration
}

// NewProxyGlobalCompromisePair selects native owners without I/O. Install the
// existing retirement/drain histories in BOTH custody databases and the kernel
// OAuthProxyGlobalConsumerMigrationSource on production before first use.
func NewProxyGlobalCompromisePair(production *ProxyStartService, preview *ProxyPreviewService, owner *database.Pool) (*ProxyGlobalCompromisePair, error) {
	if production == nil || production.forward == nil || !production.bindGlobal || preview == nil || preview.signin == nil ||
		preview.config.ProductionAuthority == nil || preview.config.ProductionAuthority.directory == nil || owner == nil || owner.Raw() == nil {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_global_pair"}
	}
	forward, start, primary := production.forward, preview.signin.start, preview.config.ProductionAuthority
	if start == nil || forward.config.GlobalAuthorityID != primary.authority || forward.config.ProductionDeployment != primary.deployment ||
		production.previewTenant != preview.config.TenantID || production.previewTarget != preview.config.Target ||
		forward.config.ProductionDeployment != preview.config.ProductionDeployment ||
		!sameProxyDisablePairDatabase(owner, primary.pool) || owner.Raw() == forward.pool.Raw() || owner.Raw() == start.pool.Raw() ||
		!sameProxyDisablePairDatabase(forward.pool, primary.pool) || sameProxyDisablePairDatabase(forward.pool, start.pool) {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_global_pair"}
	}
	profile, found := start.profiles[production.profile.ID]
	if !found || profile.Version != production.profile.Version || profile.Issuer != production.profile.Issuer || profile.ClientID != production.profile.ClientID {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_global_pair"}
	}
	settle := max(forward.config.MaximumDuration, start.config.MaximumDuration)
	if settle <= 0 || settle > 20*time.Second {
		return nil, identity.InvalidInputError{Field: "oauth_proxy_global_pair_duration"}
	}
	frame, err := json.Marshal([]any{"identity.oauth.proxy-global-pair.v1", primary.authority, primary.tenant, primary.deployment,
		forward.config.Schema, start.config.Schema, production.previewTarget, production.profile, settle})
	if err != nil {
		return nil, identity.UnavailableError{}
	}
	return &ProxyGlobalCompromisePair{production: production, preview: preview, primary: primary, owner: owner, provider: production.profile.ID,
		contract: kernel.StatusConsumerContract{Version: 1, Fingerprint: sha256.Sum256(frame)}, duration: min(forward.config.MaximumDuration, start.config.MaximumDuration), settle: settle}, nil
}

// Contract returns the exact selected-pair fingerprint for native global
// admission. It is configuration identity, not proof of cleanup or authority.
func (p *ProxyGlobalCompromisePair) Contract() kernel.StatusConsumerContract {
	if p == nil {
		return kernel.StatusConsumerContract{}
	}
	return p.contract
}

func (*ProxyGlobalCompromisePair) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.ProxyGlobalCompromisePair(redacted)"))
}

func (p *ProxyGlobalCompromisePair) source(ctx context.Context, scope kernel.OAuthProxyGlobalConsumerScope) (kernel.OAuthProxyGlobalConsumerAdmission, error) {
	if p == nil || p.primary == nil || ctx == nil || scope.AuthorityID != p.primary.authority {
		return kernel.OAuthProxyGlobalConsumerAdmission{}, identity.ForbiddenError{}
	}
	work, stop := context.WithTimeout(ctx, p.duration)
	defer stop()
	tx, err := p.owner.Raw().Begin(work)
	if err != nil {
		return kernel.OAuthProxyGlobalConsumerAdmission{}, providerAuthorityFailure(work)
	}
	//glippy:ignore discarded-error -- safety net; after Commit, Rollback only reports the closed transaction.
	defer tx.Rollback(work)
	admission, err := kernel.PrepareOAuthProxyGlobalConsumer(work, tx, scope, p.contract, p.settle)
	if err != nil {
		return admission, err
	}
	if err := tx.Commit(work); err != nil {
		return kernel.OAuthProxyGlobalConsumerAdmission{}, providerAuthorityFailure(work)
	}
	return admission, nil
}

// StepProduction advances the existing bounded native drain for production.
// The first scan waits out the maximum selected writer lifetime after the
// source commit; it does not sleep or renew authority. Retry exact scope after
// conflict, cancellation or unknown settlement. Each Step retires at most one
// target. Discovery examines at most scanLimit+1 rows, with scanLimit in [1,32];
// source, estate and checkpoint checks use bounded point/range probes.
func (p *ProxyGlobalCompromisePair) StepProduction(ctx context.Context, scope kernel.OAuthProxyGlobalConsumerScope, scanLimit uint16) (ProxyRetirementDrainProgress, error) {
	return p.step(ctx, scope, scanLimit, kernel.OAuthProxyRetireProduction)
}

// StepPreview advances the same native drain in the actual preview database.
// It consumes only old proxy grants, never users, accounts or sessions.
func (p *ProxyGlobalCompromisePair) StepPreview(ctx context.Context, scope kernel.OAuthProxyGlobalConsumerScope, scanLimit uint16) (ProxyRetirementDrainProgress, error) {
	return p.step(ctx, scope, scanLimit, kernel.OAuthProxyRetirePreview)
}

func (p *ProxyGlobalCompromisePair) step(ctx context.Context, scope kernel.OAuthProxyGlobalConsumerScope, limit uint16, kind kernel.OAuthProxyRetirementKind) (ProxyRetirementDrainProgress, error) {
	if limit == 0 || limit > proxyRetirementDiscoveryMaxScan {
		return ProxyRetirementDrainProgress{}, invalidProxyRetirementDrain()
	}
	source, err := p.source(ctx, scope)
	if err != nil {
		return ProxyRetirementDrainProgress{}, err
	}
	if err := p.requireSingleTenant(ctx); err != nil {
		return ProxyRetirementDrainProgress{}, err
	}
	origin := &proxyGlobalOrigin{pair: p, source: source, kind: kind}
	forward, start := p.production.forward, p.preview.signin.start
	d := ProxyRetirementDrain{global: origin, duration: p.duration, kind: kind, pool: forward.pool, schema: forward.config.Schema, deployment: forward.config.ProductionDeployment}
	if kind == kernel.OAuthProxyRetirePreview {
		d.pool, d.schema, d.deployment = start.pool, start.config.Schema, p.preview.config.Target.Deployment
	}
	d.list = func(ctx context.Context, _ *ProxyRetirementAuthority, r ProxyRetirementDiscoveryRequest) (ProxyRetirementDiscoveryPage, error) {
		return origin.list(ctx, r.AfterFlowID, r.ScanLimit)
	}
	d.retire = func(ctx context.Context, _ *ProxyRetirementAuthority, r ProxyOriginRetirementRequest) (identity.CommandResult, error) {
		return origin.retire(ctx, r)
	}
	return d.Step(ctx, limit)
}

func (d *ProxyRetirementDrain) stepGlobal(ctx context.Context, limit uint16) (ProxyRetirementDrainProgress, error) {
	p, source := d.global.pair, d.global.source
	// A preview Bind admitted just before the production advance can still be
	// in flight. Its fixed native deadline is the only permitted grace period.
	var now time.Time
	if err := p.owner.Raw().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return ProxyRetirementDrainProgress{}, providerAuthorityFailure(ctx)
	}
	if source.DrainAfter.IsZero() || now.Before(source.DrainAfter) {
		return ProxyRetirementDrainProgress{}, identity.ConflictError{}
	}
	key := proxyRetirementDrainKey{global: &source, tenant: p.primary.tenant, provider: p.provider, kind: d.kind, deployment: d.deployment}
	return d.step(ctx, limit, key, ProviderAuthorityChange{}, p.primary.tenant)
}

// Acknowledge records this exact pending proxy consumer only after durable
// exhaustion on BOTH actual origins. It does not complete the global cascade.
// Unknown commit is never inferred as rollback: retry the exact scope to read
// the original acknowledged timestamp. No local cleanup is repeated by ack.
func (p *ProxyGlobalCompromisePair) Acknowledge(ctx context.Context, scope kernel.OAuthProxyGlobalConsumerScope) (kernel.OAuthProxyGlobalConsumerAdmission, error) {
	source, err := p.source(ctx, scope)
	if err != nil || !source.AcknowledgedAt.IsZero() {
		return source, err
	}
	work, stop := context.WithTimeout(ctx, p.duration)
	defer stop()
	if err := p.requireSingleTenant(work); err != nil {
		return kernel.OAuthProxyGlobalConsumerAdmission{}, err
	}
	for _, kind := range []kernel.OAuthProxyRetirementKind{kernel.OAuthProxyRetireProduction, kernel.OAuthProxyRetirePreview} {
		pool, schema, deployment := p.production.forward.pool, p.production.forward.config.Schema, p.primary.deployment
		if kind == kernel.OAuthProxyRetirePreview {
			pool, schema, deployment = p.preview.signin.start.pool, p.preview.signin.start.config.Schema, p.preview.config.Target.Deployment
		}
		key := proxyRetirementDrainKey{global: &source, tenant: p.primary.tenant, provider: p.provider, kind: kind, deployment: deployment}
		state, err := (proxyRetirementDrainStore{pool: pool.Raw(), table: rpQuotedSchema(schema) + ".proxy_retirement_drains", key: key}).read(work)
		if err != nil {
			return kernel.OAuthProxyGlobalConsumerAdmission{}, err
		}
		if !state.exhausted || state.page != nil {
			return kernel.OAuthProxyGlobalConsumerAdmission{}, identity.ConflictError{}
		}
	}
	tx, err := p.owner.Raw().Begin(work)
	if err != nil {
		return kernel.OAuthProxyGlobalConsumerAdmission{}, providerAuthorityFailure(work)
	}
	//glippy:ignore discarded-error -- safety net; after Commit, Rollback only reports the closed transaction.
	defer tx.Rollback(work)
	ack, err := kernel.AcknowledgeOAuthProxyGlobalConsumer(work, tx, scope, p.contract)
	if err != nil {
		return kernel.OAuthProxyGlobalConsumerAdmission{}, err
	}
	if err := tx.Commit(work); err != nil {
		return kernel.OAuthProxyGlobalConsumerAdmission{}, identity.UnknownCommitError{CommandID: scope.SourceCommandID}
	}
	return ack, nil
}

type proxyGlobalOrigin struct {
	pair   *ProxyGlobalCompromisePair
	source kernel.OAuthProxyGlobalConsumerAdmission
	kind   kernel.OAuthProxyRetirementKind
}

func (g *proxyGlobalOrigin) covers(b oauth.ProxyOIDCEvidenceBinding, originalGlobal uint64) bool {
	p := g.pair
	return b.TenantID == p.primary.tenant && b.ProductionDeployment == p.primary.deployment && b.PreviewDeployment == p.preview.config.Target.Deployment &&
		b.ProviderID == p.provider && b.ProductionGlobalAuthority == p.primary.authority && b.ProductionGlobalVersion != 0 &&
		b.ProductionGlobalVersion == originalGlobal && originalGlobal <= g.source.BeforeVersion
}

// Two primary-key range probes fail closed for an estate outside this frozen
// singleton tenant. They do not scan/decrypt every tenant to infer coverage.
func (p *ProxyGlobalCompromisePair) requireSingleTenant(ctx context.Context) error {
	work, stop := context.WithTimeout(ctx, p.duration)
	defer stop()
	for _, local := range []struct {
		pool          *database.Pool
		schema, table string
	}{
		{p.production.forward.pool, p.production.forward.config.Schema, "proxy_transactions"},
		{p.preview.signin.start.pool, p.preview.signin.start.config.Schema, "proxy_preview_bindings"},
	} {
		table := rpQuotedSchema(local.schema) + "." + local.table
		var foreign bool
		statement := `SELECT EXISTS(SELECT 1 FROM ` + table + ` WHERE tenant_id<$1 LIMIT 1) OR EXISTS(SELECT 1 FROM ` + table + ` WHERE tenant_id>$1 LIMIT 1)`
		if err := local.pool.Raw().QueryRow(work, statement, string(p.primary.tenant)).Scan(&foreign); err != nil {
			return providerAuthorityFailure(work)
		}
		if foreign {
			return identity.ForbiddenError{}
		}
	}
	return nil
}

func (g *proxyGlobalOrigin) retire(ctx context.Context, request ProxyOriginRetirementRequest) (identity.CommandResult, error) {
	p := g.pair
	// Reauthenticate immutable native admission before any reservation; neither
	// cursor discovery nor an earlier successful read grants retirement authority.
	if _, err := p.source(ctx, g.source.Scope); err != nil {
		return identity.CommandResult{}, err
	}
	forward, start := p.production.forward, p.preview.signin.start
	pool, directory, config := forward.pool, forward.directory, forward.config.Coordinator
	actor, policy, version, retention := forward.config.Actor, forward.config.PolicyID, forward.config.PolicyVersion, forward.config.AuditRetention
	phase := proxyRetirementPhase{global: g, kind: g.kind, schema: forward.config.Schema, production: p.primary.deployment, envelopes: forward.envelopes, request: request}
	if g.kind == kernel.OAuthProxyRetirePreview {
		pool, directory, config = start.pool, start.directory, start.config.Coordinator
		actor, policy, version, retention = p.preview.config.ActorID, start.config.PolicyID, start.config.Coordinator.AdmissionPolicy.PolicyVersion, start.config.AuditRetentionPolicyVersion
		phase.schema, phase.preview, phase.envelopes = start.config.Schema, p.preview.config.Target.Deployment, start.envelopes
	}
	op := kernel.OAuthProxyOriginRetirementOperation()
	binding := identity.CommandBinding{CommandID: request.CommandID, TenantID: p.primary.tenant, ActorID: actor, ActorKind: authorization.SubjectServiceAccount,
		AnonymousFlowID: string(request.FlowID), RecordID: string(request.FlowID), CorrelationID: string(request.OriginCommandID),
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: policy, PolicyVersion: version}
	command, err := kernel.NewOAuthProxyOriginRetirementCommand(binding, g.kind, g.source.Scope.SourceCommandID, g.source.AfterVersion)
	if err != nil {
		return identity.CommandResult{}, err
	}
	return phase.executeCommand(ctx, pool, directory, config, command, binding, retention, true)
}

func (g *proxyGlobalOrigin) list(ctx context.Context, after identity.PreAuthTransactionID, limit uint16) (ProxyRetirementDiscoveryPage, error) {
	if err := validateProxyRetirementDiscoveryRequest(ProxyRetirementDiscoveryRequest{AfterFlowID: after, ScanLimit: limit}); err != nil {
		return ProxyRetirementDiscoveryPage{}, err
	}
	p := g.pair
	forward, start := p.production.forward, p.preview.signin.start
	pool, envelopes, statement := forward.pool, forward.envelopes, productionRetirementDiscoverySQL(rpQuotedSchema(forward.config.Schema)+".proxy_transactions")
	if g.kind == kernel.OAuthProxyRetirePreview {
		pool, envelopes, statement = start.pool, start.envelopes, previewRetirementDiscoverySQL(rpQuotedSchema(start.config.Schema)+".proxy_preview_bindings")
	}
	rows, err := pool.Raw().Query(ctx, statement, string(p.primary.tenant), string(after), int(limit)+1)
	if err != nil {
		return ProxyRetirementDiscoveryPage{}, providerAuthorityFailure(ctx)
	}
	data := make([]proxyRetirementDiscoveryRow, 0, int(limit)+1)
	defer func() {
		for i := range data {
			clear(data[i].binding)
		}
	}()
	for rows.Next() {
		data = append(data, proxyRetirementDiscoveryRow{})
		if err := data[len(data)-1].scan(rows, g.kind == kernel.OAuthProxyRetirePreview); err != nil {
			rows.Close()
			return ProxyRetirementDiscoveryPage{}, providerAuthorityFailure(ctx)
		}
	}
	rows.Close()
	if rows.Err() != nil {
		return ProxyRetirementDiscoveryPage{}, providerAuthorityFailure(ctx)
	}
	page := ProxyRetirementDiscoveryPage{}
	for i := 0; i < min(int(limit), len(data)); i++ {
		r := data[i]
		flow, err := identity.ParsePreAuthTransactionID(r.flow)
		if err != nil {
			return ProxyRetirementDiscoveryPage{}, identity.UnavailableError{}
		}
		page.Scanned++
		if i == int(limit)-1 && len(data) > int(limit) {
			page.NextAfterFlowID = flow
		}
		// A retired original, or an expired preview binding whose proof is
		// already erased, has nothing left to retire.
		if r.version == "3" || r.version == "4" && g.kind == kernel.OAuthProxyRetirePreview {
			continue
		}
		if r.version != "1" && r.version != "2" {
			return ProxyRetirementDiscoveryPage{}, identity.UnavailableError{}
		}
		origin, callback := identity.CommandID(base64.RawURLEncoding.EncodeToString(r.origin)), identity.CommandID(base64.RawURLEncoding.EncodeToString(r.callback))
		var evidence oauth.ProxyOIDCEvidenceBinding
		var global uint64
		if g.kind == kernel.OAuthProxyRetirePreview {
			stored, _, err := openProxyPreviewBinding(ctx, envelopes, proxyPreviewBindingLocator{Tenant: p.primary.tenant, Flow: flow, OriginCommand: origin, CallbackCommand: callback, IssuedAt: r.issued.UTC(), ExpiresAt: r.expires.UTC()}, r.binding)
			if err != nil {
				return ProxyRetirementDiscoveryPage{}, err
			}
			evidence, global = stored.Evidence, stored.Evidence.ProductionGlobalVersion
		} else {
			profile, err := strconv.ParseUint(r.profile, 10, 64)
			if err != nil || r.stateKey < 1 || r.stateKey > 4294967295 || len(r.digest) != 32 {
				return ProxyRetirementDiscoveryPage{}, identity.UnavailableError{}
			}
			stored, err := openProxyOriginalBinding(ctx, envelopes, proxyBindingLocator{Tenant: p.primary.tenant, Transaction: flow, OriginCommand: origin, CallbackCommand: callback, Production: r.production, Provider: r.provider, CallbackURI: r.callbackURI, ProviderVersion: profile, StateKeyVersion: uint32(r.stateKey), LookupDigest: [32]byte(r.digest), IssuedAt: r.issued.UTC(), ExpiresAt: r.expires.UTC()}, r.binding)
			if err != nil {
				return ProxyRetirementDiscoveryPage{}, err
			}
			evidence, global = stored.Evidence, stored.GlobalVersion
		}
		// A legacy or different estate cannot silently disappear from the frozen
		// consumer's completion proof. Its owner must explicitly reconcile it.
		target := p.preview.config.Target
		if evidence.ProductionGlobalAuthority != p.primary.authority || evidence.ProductionDeployment != p.primary.deployment || evidence.PreviewDeployment != target.Deployment || evidence.ProviderID != p.provider ||
			evidence.PreviewOrigin != target.Origin || evidence.PreviewRedirect != target.Redirect || evidence.Recipient != target.Recipient {
			return ProxyRetirementDiscoveryPage{}, identity.ForbiddenError{}
		}
		if g.covers(evidence, global) {
			page.Origins = append(page.Origins, ProxyRetirementOrigin{OriginCommandID: origin, FlowID: flow})
		}
	}
	return page, nil
}
