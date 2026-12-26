package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

const proxyPreviewExpiryHistory = "identity_social_oauth_preview_expiry"

// proxyPreviewExpiryMigrationHistory adds the terminal expired binding state
// after the clock lead and the preview retirement schema, in its own
// namespace allocated directly above the lead retirement (2004-2006). Its
// expand introduces expired_at, which is its collision guard; its cutover
// reuses the clock-lead check's name, so readiness requires that check to
// carry the expired branch.
func proxyPreviewExpiryMigrationHistory(ctx context.Context, schema string) (migrationHistory, error) {
	const version = clockLeadVersionBase + 6
	steps, err := (oauthpg.ProxyPreviewExpiryMigrationSource{Schema: schema, Version: version}).Load(ctx)
	if err != nil {
		return migrationHistory{}, err
	}
	h := migrationHistory{namespace: proxyPreviewExpiryHistory, history: steps, owners: make(map[migrations.Version]ModuleID, len(steps)),
		guards: []migrationGuard{
			{version: version, schema: schema, columns: []string{"proxy_preview_bindings.expired_at"}},
			{version: version + 2, schema: schema, constraints: []string{proxyPreviewClockLeadShapeName}, constraintValue: "expired_at", readinessOnly: true},
		}}
	for _, step := range steps {
		h.owners[step.Version()] = "identity/oauth/postgres"
	}
	return h, nil
}

// OAuthProxyPreviewExpiryWorker erases the sealed proof of preview bindings
// whose expiry has passed. It borrows the initialized primary graph and owns
// no background work: the operator schedules Sweep.
type OAuthProxyPreviewExpiryWorker struct{ features FeatureSet }

// OAuthProxyPreviewExpiry returns the expiry worker of a graph that composes
// the OAuth proxy preview. It cannot run until the graph's startup has
// succeeded.
func (f FeatureSet) OAuthProxyPreviewExpiry() (*OAuthProxyPreviewExpiryWorker, error) {
	if f.state == nil {
		return nil, identity.UnavailableError{}
	}
	f.state.mu.Lock()
	defer f.state.mu.Unlock()
	s := f.state.features
	if f.state.closed || s == nil || !s.composed || s.oauthProxyPreview == nil {
		return nil, identity.UnavailableError{}
	}
	return &OAuthProxyPreviewExpiryWorker{features: f}, nil
}

// Sweep runs one page of oauthpg.ProxyPreviewService.EraseExpiredBindings:
// maximum 1..100, an empty cursor first, then the returned cursor until it is
// empty.
func (w *OAuthProxyPreviewExpiryWorker) Sweep(ctx context.Context, maximum int, cursor string) (int, string, error) {
	if w == nil || w.features.state == nil {
		return 0, "", identity.UnavailableError{}
	}
	work, done, err := w.features.state.enterFeature(ctx, true)
	if err != nil {
		return 0, "", err
	}
	defer done()
	preview := w.features.state.features.oauthProxyPreview
	if preview == nil {
		return 0, "", identity.UnavailableError{}
	}
	return preview.owner.EraseExpiredBindings(work, maximum, cursor)
}
