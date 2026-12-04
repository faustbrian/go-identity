package reference

import (
	"context"

	oauthhttp "github.com/faustbrian/go-identity/http/oauth"
	oauthpg "github.com/faustbrian/go-identity/oauth/postgres"
)

type providerInfoHTTP struct{ owner *oauthpg.LinkService }

func (p providerInfoHTTP) ReadProviderInfo(ctx context.Context, in oauthhttp.ProviderInfoInput) (oauthhttp.ProviderInfoResult, error) {
	result, err := p.owner.ProviderInfo(ctx, oauthpg.ProviderInfoRequest(in))
	return oauthhttp.ProviderInfoResult(result), err
}
