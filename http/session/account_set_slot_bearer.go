package sessionhttp

import (
	"net/http"

	auth "github.com/faustbrian/go-authentication/v2"
	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

// ReadAccountSetSlotBearer borrows only the exact existing named slot cookie.
// It performs strict transport parsing, not container membership, account
// selection or authentication. The consuming native owner must independently
// authenticate this cookie, its own synchronizer and original container/flow.
// An ordinary host cookie or another slot never substitutes for a missing slot.
func ReadAccountSetSlotBearer(decoder *identityhttp.RequestDecoder, r *http.Request, slot uint8) (auth.BearerCredential, bool, error) {
	name, err := accountSetSlotCookieName(slot)
	if decoder == nil || r == nil || err != nil {
		return auth.BearerCredential{}, false, session.ErrInvalidInput
	}
	bearer, present, err := decoder.CookieBearer(r, name, identityhttp.HeaderOptional)
	if err != nil || !present {
		return auth.BearerCredential{}, false, err
	}
	if _, err := session.ParseToken(bearer.Token()); err != nil {
		return auth.BearerCredential{}, false, err
	}
	return bearer, true, nil
}
