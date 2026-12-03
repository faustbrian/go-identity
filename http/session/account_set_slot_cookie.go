package sessionhttp

import (
	"net/http"
	"strconv"

	identityhttp "github.com/faustbrian/go-identity/http"
	"github.com/faustbrian/go-identity/session"
)

func accountSetSlotCookieName(slot uint8) (string, error) {
	if slot < 1 || slot > 8 {
		return "", session.ErrInvalidInput
	}
	return "__Host-identity-account-slot-" + strconv.Itoa(int(slot)), nil
}

// Account selection retains only the explicitly selected original account's
// custody. An ordinary session or another account slot is never a substitute.
func readAccountSetSlotCookie(decoder *identityhttp.RequestDecoder, r *http.Request, slot uint8) (session.Credential, bool, error) {
	name, err := accountSetSlotCookieName(slot)
	if err != nil {
		return session.Credential{}, false, err
	}
	bearer, present, err := decoder.CookieBearer(r, name, identityhttp.HeaderOptional)
	if err != nil || !present {
		return session.Credential{}, false, err
	}
	token, err := session.ParseToken(bearer.Token())
	if err != nil {
		return session.Credential{}, false, err
	}
	credential, err := session.NewCredential(session.CredentialCookie, token)
	if err != nil {
		return session.Credential{}, false, err
	}
	return credential, true, nil
}
