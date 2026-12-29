package emailhttp

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x addressState) LogValue() slog.Value                { return slog.StringValue(fmt.Sprint(x)) }
func (x currentAddressState) MarshalText() ([]byte, error) { return x.MarshalJSON() }
