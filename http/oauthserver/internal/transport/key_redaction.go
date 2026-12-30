package transport

import (
	"fmt"
	identityhttp "github.com/faustbrian/go-identity/http"
	"log/slog"
)

// Services and states below now redact by value as well as by pointer.
func (x protocolInput) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (protocolInput) MarshalJSON() ([]byte, error)   { return nil, identityhttp.ErrInvalidInput }
func (x protocolInput) MarshalText() ([]byte, error) { return x.MarshalJSON() }
