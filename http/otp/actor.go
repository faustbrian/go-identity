package otphttp

import (
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// validActorID applies the OTP request bound on the configured actor at
// construction: 1..128 bytes of valid UTF-8 without control runes, the bound
// every native OTP request validates (otp/send_service.go:116,
// otp/check_service.go:55). Authorization alone admits any non-empty ID, so
// without it a misconfigured actor would refuse every request instead.
func validActorID(id identity.ActorID) bool {
	if len(id) == 0 || len(id) > 128 || !utf8.ValidString(string(id)) {
		return false
	}
	for _, r := range string(id) {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
