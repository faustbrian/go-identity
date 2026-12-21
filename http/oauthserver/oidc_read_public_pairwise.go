package oauthserverhttp

import (
	"context"

	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewPublicPairwiseOIDCReadFeature selects discovery, JWKS and bearer-only
// UserInfo for a native public browser issuer with default and pairwise subjects.
// The caller must compose native pairwise subject custody and bearer UserInfo.
// Both Basic and public-none token and revocation siblings must be mounted as
// advertised; this constructor neither selects clients nor rewrites metadata.
func NewPublicPairwiseOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadWithAuthentication(ctx, c, []string{"public", "pairwise"}, []string{"openid"}, []string{"client_secret_basic", "none"}, nil)
}
