package phonehttp

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x changeBody) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x changeState) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x removalState) LogValue() slog.Value        { return slog.StringValue(fmt.Sprint(x)) }
func (x signupRecoveryState) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x signupSendState) LogValue() slog.Value     { return slog.StringValue(fmt.Sprint(x)) }
func (x signupVerifyInput) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x signupVerifyState) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
