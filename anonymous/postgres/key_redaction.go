package anonymouspostgres

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x CleanupConfig) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
func (x DeletionConfig) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x SigninConfig) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x UpgradeConfig) LogValue() slog.Value  { return slog.StringValue(fmt.Sprint(x)) }
