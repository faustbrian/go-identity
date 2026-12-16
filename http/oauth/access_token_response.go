package oauthhttp

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	identity "github.com/faustbrian/go-identity"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/oauth"
)

// AccessTokenResult requires an explicit string projection inside Use. Buffer
// the complete result before committing HTTP success, so denied or expired
// custody cannot produce a partial credential response. Once started is true,
// the caller must not append a second response, even if the write failed.
func writeAccessTokenResponse(w http.ResponseWriter, r *http.Request, result oauth.AccessTokenResult) (started bool, err error) {
	defer result.Destroy()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r == nil || result.Completion() != identity.CommitOutcomeCommitted {
		return false, identityhttp.ErrUnavailable
	}

	var body []byte
	defer func() { clear(body) }()
	err = result.Use(r.Context(), func(ctx context.Context, access oauth.AccessTokenBytes) error {
		if ctx.Err() != nil {
			return identityhttp.ErrUnavailable
		}
		var err error
		// #nosec G117 -- this endpoint exists to return the provider access token to its authenticated owner.
		body, err = json.Marshal(struct {
			AccessToken string    `json:"accessToken"`
			ExpiresAt   time.Time `json:"expiresAt"`
			Scopes      []string  `json:"scopes"`
			Completion  string    `json:"completion"`
		}{string(access.Bytes()), result.ExpiresAt(), result.Scopes(), "committed"})
		return err
	})
	if err != nil || r.Context().Err() != nil {
		return false, identityhttp.ErrUnavailable
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	written, err := w.Write(body)
	if err != nil || written != len(body) {
		return true, identityhttp.ErrUnavailable
	}
	return true, nil
}
