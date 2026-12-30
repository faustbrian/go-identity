package postgres

import (
	"fmt"
	"github.com/faustbrian/go-identity/email"
	"log/slog"
)

// Services and states below now redact by value as well as by pointer.
func (x DeletionCheckpointContributor) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (DeletionCheckpointContributor) MarshalJSON() ([]byte, error) {
	return nil, email.InvalidLifecycleCheckpointError{}
}
func (x DeletionCheckpointContributor) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x LifecycleCheckpointContributor) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (LifecycleCheckpointContributor) MarshalJSON() ([]byte, error) {
	return nil, email.InvalidLifecycleCheckpointError{}
}
func (x LifecycleCheckpointContributor) MarshalText() ([]byte, error) { return x.MarshalJSON() }
