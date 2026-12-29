package oauthserverbase

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (sessionTokenResponse) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "oauthserverbase.sessionTokenResponse(redacted)")
}
func (sessionTokenResponse) LogValue() slog.Value {
	return slog.StringValue("oauthserverbase.sessionTokenResponse(redacted)")
}
