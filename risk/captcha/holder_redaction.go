package captcha

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (Client) Format(s fmt.State, _ rune)   { _, _ = io.WriteString(s, "captcha.Client(redacted)") }
func (Client) LogValue() slog.Value         { return slog.StringValue("captcha.Client(redacted)") }
func (Client) MarshalJSON() ([]byte, error) { return nil, errSensitive }
func (Client) MarshalText() ([]byte, error) { return nil, errSensitive }
