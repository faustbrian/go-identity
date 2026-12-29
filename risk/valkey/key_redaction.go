package valkey

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x Credential) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x VelocityRecoveryConfig) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x commandLayout) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x commandPlan) LogValue() slog.Value            { return slog.StringValue(fmt.Sprint(x)) }
func (x mutationDispatcher) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x nativeCredential) LogValue() slog.Value       { return slog.StringValue(fmt.Sprint(x)) }
func (x nativeTransportConfig) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x ownedRecovery) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
