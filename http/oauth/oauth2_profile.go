package oauthhttp

import (
	"context"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

func snapshotQueryProfile(provider oauth.ProviderProfile, selected *oauth.OAuth2UserInfoDetails) (*oauth.OAuth2UserInfoDetails, error) {
	if selected == nil {
		if provider.ValidateQueryCallback() != nil {
			return nil, identityhttp.ErrInvalidInput
		}
		return nil, nil
	}
	snapshot := *selected
	if (oauth.OAuth2UserInfoProfile{Profile: provider, Details: snapshot}).Validate() != nil {
		return nil, identityhttp.ErrInvalidInput
	}
	return &snapshot, nil
}

func parseSelectedQueryCallback(ctx context.Context, raw string, provider oauth.ProviderProfile, selected *oauth.OAuth2UserInfoDetails) (oauth.Callback, error) {
	if selected == nil {
		return oauth.ParseQueryCallback(ctx, raw, provider)
	}
	return oauth.ParseOAuth2QueryCallback(ctx, raw, provider.RedirectURI, oauth.OAuth2UserInfoProfile{Profile: provider, Details: *selected})
}
