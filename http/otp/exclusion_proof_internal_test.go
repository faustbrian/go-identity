package otphttp

import (
	"slices"
	"testing"
	"unicode"

	identifier "github.com/faustbrian/go-identifier/v2"
	"github.com/faustbrian/go-identity/i18n"
	"golang.org/x/text/unicode/norm"
)

// These rows prove the preconditions that .coverage-exclusions cites for
// branches no request can reach. Each feeds the branch's exact fixed input.

func TestExclusionProofFixedErrorCodesRegister(t *testing.T) {
	for name, ids := range map[string][]i18n.ErrorIdentity{
		"send":         sendIdentities(sendPublicErrorCodes),
		"send+captcha": sendIdentities(append(slices.Clone(sendPublicErrorCodes), "captcha_rejected")),
		"signin":       signinIdentities(),
	} {
		registry := i18n.NewErrorRegistry()
		for _, id := range ids {
			if err := registry.Register(id, i18n.MessageID(id), i18n.ParameterSchema{}); err != nil {
				t.Fatal("a fixed public error code does not register", name, id, err)
			}
		}
	}
}

func sendIdentities(codes []string) []i18n.ErrorIdentity {
	out := make([]i18n.ErrorIdentity, 0, len(codes))
	for _, code := range codes {
		out = append(out, sendPublicError(code).ErrorIdentity())
	}
	return out
}

func signinIdentities() []i18n.ErrorIdentity {
	out := make([]i18n.ErrorIdentity, 0, len(signinPublicErrorCodes))
	for _, code := range signinPublicErrorCodes {
		out = append(out, signinPublicError(code).ErrorIdentity())
	}
	return out
}

// The email parser normalizes the local part with the configured profile
// (go-identity/email/address.go:113). Its output can only hold runes that
// single-rune normalization yields or composites whose decomposition it
// recombines, and no control rune has a canonical or compatibility
// decomposition. So when no profile maps a non-control rune to a control
// rune, a normalized local part holds no rune otp.NewDestinationInput
// (otp/digest.go:128) refuses: the parser's own check at
// email/address.go:101-104 already removed every control input rune.
func TestExclusionProofLocalPartNormalizationIntroducesNoControlRune(t *testing.T) {
	var profiles []identifier.NormalizationProfile
	for _, form := range []identifier.UnicodeNormalization{identifier.UnicodeNormalizationNone, identifier.UnicodeNormalizationNFC, identifier.UnicodeNormalizationNFKC} {
		for _, fold := range []bool{false, true} {
			profile, err := identifier.NewNormalizationProfile(identifier.NormalizationProfileSpec{ID: "proof", Version: 1, Unicode: form, CaseFold: fold, MaximumBytes: 4096})
			if err != nil {
				t.Fatal(err)
			}
			profiles = append(profiles, profile)
		}
	}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if r >= 0xD800 && r <= 0xDFFF {
			continue
		}
		if unicode.IsControl(r) {
			if norm.NFKD.String(string(r)) != string(r) {
				t.Fatalf("control rune %U has a decomposition", r)
			}
			continue
		}
		for _, profile := range profiles {
			out, err := identifier.Normalize(identifier.Input(string(r)), profile)
			if err != nil {
				continue
			}
			for _, part := range out.Record().Value {
				if unicode.IsControl(part) {
					t.Fatalf("rune %U normalizes to control rune %U", r, part)
				}
			}
		}
	}
}
