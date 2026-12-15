package oauthhttp

import (
	"encoding/json"
	"net/http"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

// The header owner supplies key after exactly-one Idempotency-Key validation.
// The body cannot supply a retry key or select provider refresh authority.
func decodeAccessTokenBody(decoder *identityhttp.RequestDecoder, r *http.Request, key identity.IdempotencyKey) (oauth.AccessTokenRequest, error) {
	var zero oauth.AccessTokenRequest
	body, err := identityhttp.DecodeJSON[map[string]json.RawMessage](decoder, r)
	if err != nil || len(body) != 3 || len(r.Trailer) != 0 {
		return zero, identityhttp.ErrInvalidInput
	}
	var rawAccount, refresh string
	var rawScopes []string
	if json.Unmarshal(body["accountID"], &rawAccount) != nil ||
		json.Unmarshal(body["scopes"], &rawScopes) != nil || rawScopes == nil ||
		json.Unmarshal(body["refresh"], &refresh) != nil || refresh != "stored_only" {
		return zero, identityhttp.ErrInvalidInput
	}
	account, err := identity.ParseAccountID(rawAccount)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	scopes, err := oauth.NewScopeSet(rawScopes)
	if err != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	request := oauth.AccessTokenRequest{
		Account: account, Scopes: scopes, Refresh: oauth.StoredAccessTokenOnly(), IdempotencyKey: key,
	}
	if request.Validate() != nil {
		return zero, identityhttp.ErrInvalidInput
	}
	return request, nil
}
