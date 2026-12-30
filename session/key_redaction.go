package session

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x StatelessSessionConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x StatelessSessionKey) MarshalText() ([]byte, error)    { return x.MarshalJSON() }

// Services and states below now redact by value as well as by pointer.
func (x StatelessSessionCodec) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x StatelessSessionCodec) MarshalText() ([]byte, error) { return x.MarshalJSON() }
