package anonymouspostgres

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/anonymous"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (signinPhase) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "anonymouspostgres.signinPhase(redacted)")
}
func (signinPhase) LogValue() slog.Value {
	return slog.StringValue("anonymouspostgres.signinPhase(redacted)")
}
func (signinPhase) MarshalJSON() ([]byte, error) { return nil, anonymous.ErrDisclosure }
func (signinPhase) MarshalText() ([]byte, error) { return nil, anonymous.ErrDisclosure }

func (upgradePreparation) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "anonymouspostgres.upgradePreparation(redacted)")
}
func (upgradePreparation) LogValue() slog.Value {
	return slog.StringValue("anonymouspostgres.upgradePreparation(redacted)")
}
func (upgradePreparation) MarshalJSON() ([]byte, error) {
	return nil, anonymous.ErrDisclosure
}
func (upgradePreparation) MarshalText() ([]byte, error) {
	return nil, anonymous.ErrDisclosure
}
