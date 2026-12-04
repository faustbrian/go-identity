package transport

import (
	"net/http"
	"strings"
	"time"

	identity "github.com/faustbrian/go-identity"
	oauth "github.com/faustbrian/go-oauth-server"
)

// Native Service.Token owns grant and OIDC selection. The HTTP boundary only
// discloses a fresh acknowledged result and must finish every explicit reveal
// before writing, so a failed refresh/ID reveal cannot leak a partial response.
func writeConfidentialCodeToken(w http.ResponseWriter, r *http.Request, now time.Time, out oauth.TokenResult) {
	if r.Context().Err() != nil || now.IsZero() || out.Outcome != identity.CommitOutcomeCommitted || out.Replayed || !now.Before(out.ExpiresAt) || out.IssuedTokenType != "" {
		Reject(w, r, oauth.ErrUnavailable)
		return
	}
	access, err := out.AccessToken.Reveal()
	if err != nil {
		Reject(w, r, oauth.ErrUnavailable)
		return
	}
	var refresh, id string
	if out.RefreshToken != (oauth.Token{}) {
		refresh, err = out.RefreshToken.Reveal()
		if err != nil {
			Reject(w, r, oauth.ErrUnavailable)
			return
		}
	}
	if out.IDToken != (oauth.IDToken{}) {
		id, err = out.IDToken.Reveal()
		if err != nil {
			Reject(w, r, oauth.ErrUnavailable)
			return
		}
	}
	if r.Context().Err() != nil {
		Reject(w, r, oauth.ErrUnavailable)
		return
	}
	WriteJSON(w, http.StatusOK, struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		RefreshToken string `json:"refresh_token,omitempty"`
		IDToken      string `json:"id_token,omitempty"`
	}{access, "Bearer", int64(out.ExpiresAt.Sub(now) / time.Second), strings.Join(out.Scopes, " "), refresh, id})
}
