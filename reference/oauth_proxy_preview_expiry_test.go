package reference

import (
	"context"
	"errors"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

// The expiry worker exists only for a started graph that composes the preview.
func TestOAuthProxyPreviewExpiryWorkerNeedsAComposedPreview(t *testing.T) {
	if worker, err := (FeatureSet{}).OAuthProxyPreviewExpiry(); !errors.As(err, new(identity.UnavailableError)) || worker != nil {
		t.Fatal("an unstarted graph returned the expiry worker", err)
	}
	without := FeatureSet{state: &storeState{features: &featureState{composed: true}}}
	if worker, err := without.OAuthProxyPreviewExpiry(); !errors.As(err, new(identity.UnavailableError)) || worker != nil {
		t.Fatal("a graph without the preview returned the expiry worker", err)
	}
	with := FeatureSet{state: &storeState{features: &featureState{composed: true, oauthProxyPreview: &oauthProxyPreviewState{}}}}
	if worker, err := with.OAuthProxyPreviewExpiry(); err != nil || worker == nil {
		t.Fatal("a graph with the preview withheld the expiry worker", err)
	}
	var none *OAuthProxyPreviewExpiryWorker
	if _, _, err := none.Sweep(context.Background(), 1, ""); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a nil worker swept", err)
	}
}
