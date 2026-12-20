package reference

import (
	"context"
	"fmt"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	kernel "github.com/faustbrian/go-identity/postgres"
	database "github.com/faustbrian/go-postgres"
)

// OAuthProxyGlobalCompromise borrows one selected native pair. It exposes no
// HTTP endpoint and cannot advance global authority. The ordinary global owner
// freezes Contract before admission; this handle only retires local custody and
// acknowledges that exact proxy consumer after both origins are exhausted.
type OAuthProxyGlobalCompromise struct {
	state *storeState
	pair  *oauthpg.ProxyGlobalCompromisePair
}

func (*OAuthProxyGlobalCompromise) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("reference.OAuthProxyGlobalCompromise(redacted)"))
}

// OAuthProxyGlobalCompromise selects the actual preview graph and production
// owner. owner is a separate operator-owned production-primary pool with exact
// global consumer read/ack privileges, not the callback or preview pool. Native
// retirement and drain migrations must already be installed in both databases,
// with the kernel global consumer expansion on production. All participating
// writers must select the globally bound profile. This performs no I/O.
func (f FeatureSet) OAuthProxyGlobalCompromise(production *OAuthProxyProduction, owner *database.Pool) (*OAuthProxyGlobalCompromise, error) {
	if f.state == nil || f.state.features == nil || production == nil || production.start == nil {
		return nil, identity.ForbiddenError{}
	}
	preview := f.state.features.oauthProxyPreview
	if preview == nil || !matchingProxyProduction(preview, production) {
		return nil, identity.ForbiddenError{}
	}
	pair, err := oauthpg.NewProxyGlobalCompromisePair(production.start, preview.owner, owner)
	if err != nil {
		return nil, err
	}
	return &OAuthProxyGlobalCompromise{state: f.state, pair: pair}, nil
}

// Contract returns the native selected-pair contract, not cleanup proof.
func (g *OAuthProxyGlobalCompromise) Contract() kernel.StatusConsumerContract {
	if g == nil || g.pair == nil {
		return kernel.StatusConsumerContract{}
	}
	return g.pair.Contract()
}

// StepProduction advances at most one original through the native bounded drain.
func (g *OAuthProxyGlobalCompromise) StepProduction(ctx context.Context, s kernel.OAuthProxyGlobalConsumerScope, limit uint16) (oauthpg.ProxyRetirementDrainProgress, error) {
	work, done, err := g.enter(ctx)
	if err != nil {
		return oauthpg.ProxyRetirementDrainProgress{}, err
	}
	defer done()
	return g.pair.StepProduction(work, s, limit)
}

// StepPreview advances the actual preview's native bounded drain.
func (g *OAuthProxyGlobalCompromise) StepPreview(ctx context.Context, s kernel.OAuthProxyGlobalConsumerScope, limit uint16) (oauthpg.ProxyRetirementDrainProgress, error) {
	work, done, err := g.enter(ctx)
	if err != nil {
		return oauthpg.ProxyRetirementDrainProgress{}, err
	}
	defer done()
	return g.pair.StepPreview(work, s, limit)
}

// Acknowledge records only the original proxy consumer after both drains finish.
func (g *OAuthProxyGlobalCompromise) Acknowledge(ctx context.Context, s kernel.OAuthProxyGlobalConsumerScope) (kernel.OAuthProxyGlobalConsumerAdmission, error) {
	work, done, err := g.enter(ctx)
	if err != nil {
		return kernel.OAuthProxyGlobalConsumerAdmission{}, err
	}
	defer done()
	return g.pair.Acknowledge(work, s)
}

func (g *OAuthProxyGlobalCompromise) enter(ctx context.Context) (context.Context, func(), error) {
	if g == nil || g.state == nil || g.pair == nil || ctx == nil {
		return nil, nil, identity.ForbiddenError{}
	}
	return g.state.enterFeature(ctx, true)
}
