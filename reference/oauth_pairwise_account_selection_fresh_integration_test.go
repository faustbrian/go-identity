//go:build integration

package reference_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/faustbrian/go-identity/reference"
)

func TestReferencePostgresPairwiseAccountSelectionFreshZeroHTTPS(t *testing.T) {
	proveReferenceSignupGraphExtensions(t, false, signupGraphExtensions{postgresBaseline: true, oauthPairwiseSelectedFreshZero: true})
}

func proveReferencePairwiseFreshAccountSelectionHTTPS(t *testing.T, ctx context.Context, c reference.StoreConfiguration, features reference.FeatureSet, workers reference.WorkerSet, client *http.Client, base, origin string, cookies []*http.Cookie, csrf string, messages <-chan string, fresh func(...string) ([]*http.Cookie, string)) {
	t.Helper()
	proveReferencePairwiseAccountSelectionProfileHTTPS(t, ctx, c, features, workers, client, base, origin, cookies, csrf, messages, fresh)
}
