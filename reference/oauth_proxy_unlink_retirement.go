package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
	outbox "github.com/faustbrian/go-transactional-outbox/v2"
)

// RetireUnlinkedOAuthProxyPreviewOrigin dispatches one original unlink event
// and exact associated preview target to its existing native owner. It exposes
// no HTTP route, production writer, estate scan or terminal cascade acknowledgement.
// The selected association/retirement histories must already be installed.
// Graph startup, shutdown and cancellation guards apply; retry the same command,
// original event and exact target after an interrupted or ambiguous result.
func (f FeatureSet) RetireUnlinkedOAuthProxyPreviewOrigin(ctx context.Context, event outbox.Envelope, request oauthpg.ProxyPreviewUnlinkRetirementRequest) (identity.CommandResult, error) {
	if f.state == nil {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	work, done, err := f.state.enterFeature(ctx, true)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer done()
	preview := f.state.features.oauthProxyPreview
	if preview == nil || preview.owner == nil {
		return identity.CommandResult{}, identity.ForbiddenError{}
	}
	return preview.owner.RetireUnlinkedAccountOrigin(work, event, request)
}
