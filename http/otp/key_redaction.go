package otphttp

import (
	"fmt"
	"github.com/faustbrian/go-identity/otp"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x checkState) LogValue() slog.Value                 { return slog.StringValue(fmt.Sprint(x)) }
func (checkState) MarshalJSON() ([]byte, error)           { return nil, otp.ErrSensitiveSerialization }
func (x checkState) MarshalText() ([]byte, error)         { return x.MarshalJSON() }
func (x emailVerificationHTTPState) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
