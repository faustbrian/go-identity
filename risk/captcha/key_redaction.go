package captcha

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x CaptchaFoxEvidence) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x Config) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x HCaptchaEvidence) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x ProviderEvidence) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x RecaptchaEvidence) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x TurnstileEvidence) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
