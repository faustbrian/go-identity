package oauthserverhttp

import (
	"context"
	identityhttp "github.com/faustbrian/go-identity/http"
)

// NewPhoneOIDCReadFeature selects discovery, JWKS and bearer-only UserInfo for
// exactly openid and phone on the native confidential default-subject issuer.
// Native phone custody, consent and bearer-store selection must already exist;
// this constructor neither verifies a phone nor enables other claims or logout.
// Owners and resource lifetimes follow OIDCReadFeatureConfig.
func NewPhoneOIDCReadFeature(ctx context.Context, c OIDCReadFeatureConfig) (identityhttp.Feature, error) {
	return newOIDCReadFeature(ctx, c, []string{"public"}, []string{"openid", "phone"}, nil)
}
