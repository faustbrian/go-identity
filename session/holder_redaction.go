package session

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (digestKeyState) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "session.digestKeyState(redacted)")
}
func (digestKeyState) LogValue() slog.Value {
	return slog.StringValue("session.digestKeyState(redacted)")
}
func (digestKeyState) MarshalJSON() ([]byte, error) { return nil, ErrSecretSerialization }
func (digestKeyState) MarshalText() ([]byte, error) { return nil, ErrSecretSerialization }

// The stored session records below hold the session lookup and CSRF
// digests and are persisted as JSON, so they redact fmt and slog only.
func (cacheRecord) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "session.cacheRecord(redacted)")
}
func (cacheRecord) LogValue() slog.Value {
	return slog.StringValue("session.cacheRecord(redacted)")
}
func (cacheSession) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "session.cacheSession(redacted)")
}
func (cacheSession) LogValue() slog.Value {
	return slog.StringValue("session.cacheSession(redacted)")
}
