package risk

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (captchaReplayPolicyState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.captchaReplayPolicyState(redacted)")
}
func (captchaReplayPolicyState) LogValue() slog.Value {
	return slog.StringValue("risk.captchaReplayPolicyState(redacted)")
}
func (captchaReplayPolicyState) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (captchaReplayPolicyState) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (commandCounterPolicy) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.commandCounterPolicy(redacted)")
}
func (commandCounterPolicy) LogValue() slog.Value {
	return slog.StringValue("risk.commandCounterPolicy(redacted)")
}
func (commandCounterPolicy) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (commandCounterPolicy) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (counterCoordinator) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.counterCoordinator(redacted)")
}
func (counterCoordinator) LogValue() slog.Value {
	return slog.StringValue("risk.counterCoordinator(redacted)")
}
func (counterCoordinator) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (counterCoordinator) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }

func (velocityReplayIdentity) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "risk.velocityReplayIdentity(redacted)")
}
func (velocityReplayIdentity) LogValue() slog.Value {
	return slog.StringValue("risk.velocityReplayIdentity(redacted)")
}
func (velocityReplayIdentity) MarshalJSON() ([]byte, error) { return nil, ErrSensitiveSerialization }
func (velocityReplayIdentity) MarshalText() ([]byte, error) { return nil, ErrSensitiveSerialization }
