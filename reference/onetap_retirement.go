package reference

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
)

// DrainDisabledOneTapProviderOrigins runs one bounded page of the selected
// One Tap service's provider-disable drain. It authenticates the committed
// disable cascade with the deployment's provider operator, then retires or
// settles each unerased original of that provider, reading at most
// r.ScanLimit (1..32) custody rows. A deployment that composes the
// provider-disable cascade must schedule this call after every committed
// disable, from one place, passing the returned AfterFlowID back as the
// request's AfterFlowID until Exhausted; a transient outcome returns the
// request cursor unchanged, so the same request is safe to run again. An
// original listed in Refused was denied twice and is skipped as the cursor
// advances: it keeps its custody until it expires, so the deployment must
// alert on or record every Refused original. Originals issued under an
// earlier version of the issuance policy retire here; NewerPolicy counts those
// issued under a later version, which only a rollout running that version
// retires, so a non-zero count with no such rollout also needs an alert.
// Until it is drained, a disabled provider's pending originals keep their
// custody and are refused only by the epoch fence. It owns no background
// work, mounts no endpoint and keeps no drain state; the caller keeps the
// cursor.
func (w WorkerSet) DrainDisabledOneTapProviderOrigins(ctx context.Context, operator *oauthpg.ProviderAuthorityOperator, r oauthpg.OneTapRetirementDiscoveryRequest) (oauthpg.OneTapRetirementDrainProgress, error) {
	unchanged := oauthpg.OneTapRetirementDrainProgress{AfterFlowID: r.AfterFlowID}
	s := w.state
	if s == nil || s.features == nil || s.features.oneTap == nil || s.features.oneTap.start == nil || ctx == nil || operator == nil {
		return unchanged, identity.UnavailableError{}
	}
	bounded, done, err := s.enterFeature(ctx, true)
	if err != nil {
		return unchanged, err
	}
	defer done()
	return s.features.oneTap.start.DrainDisabledProviderOrigins(bounded, operator, r)
}
