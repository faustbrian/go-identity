package postgres

import (
	"fmt"
	"github.com/faustbrian/go-identity/apikey"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x ServiceConfig) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x ServiceConfig) MarshalText() ([]byte, error) { return x.MarshalJSON() }

// Services and states below now redact by value as well as by pointer.
func (x DeletionContributor) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (DeletionContributor) MarshalJSON() ([]byte, error)   { return nil, apikey.ErrDisclosure }
func (x DeletionContributor) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x UserAnonymization) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (UserAnonymization) MarshalJSON() ([]byte, error)     { return nil, apikey.ErrDisclosure }
func (x UserAnonymization) MarshalText() ([]byte, error)   { return x.MarshalJSON() }
