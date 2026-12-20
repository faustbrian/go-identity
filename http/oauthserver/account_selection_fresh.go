package oauthserverhttp

import (
	"net/http"
	"strconv"

	auth "github.com/faustbrian/go-authentication/v2"
	identityhttp "github.com/faustbrian/go-identity/http"
	sessionhttp "github.com/faustbrian/go-identity/http/session"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

func (p *accountSelectionHTTPProfile) admitsAge(age *uint32) bool {
	return age == nil || p != nil && (p.immediateFreshness && *age == 0 || p.positiveMaximumAge && *age > 0)
}

// Slot is routing only. The original cookie and synchronizer still pass the
// retained OAuth and native account-container owners. Ambient B2 never replaces
// A: it is borrowed only as the independent selected reauthentication proof.
func (p *accountSelectionHTTPProfile) freshChoice(decoder *identityhttp.RequestDecoder, r *http.Request, original auth.BearerCredential, choice *oauth.AccountSelectionRequest) (auth.BearerCredential, error) {
	actors, proofs := r.Header.Values("X-Account-Set-Actor-Slot"), r.Header.Values("X-Account-Set-Reauthentication-CSRF")
	if len(actors) == 0 && len(proofs) == 0 {
		return original, nil
	}
	if p == nil || !p.immediateFreshness || choice == nil || len(actors) != 1 || len(proofs) != 1 {
		return auth.BearerCredential{}, oauth.ErrInvalidRequest
	}
	slot, err := strconv.ParseUint(actors[0], 10, 8)
	if err != nil || slot < 1 || slot > 8 || strconv.FormatUint(slot, 10) != actors[0] {
		return auth.BearerCredential{}, oauth.ErrInvalidRequest
	}
	actor, present, err := sessionhttp.ReadAccountSetSlotBearer(decoder, r, uint8(slot))
	if err != nil || !present {
		return auth.BearerCredential{}, oauth.ErrAccessDenied
	}
	csrf, err := session.ParseCSRFToken(proofs[0])
	if err != nil {
		return auth.BearerCredential{}, oauth.ErrAccessDenied
	}
	choice.Reauthentication = &oauth.AccountSelectionReauthentication{Session: original, CSRF: csrf}
	return actor, nil
}
