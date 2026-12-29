package risk

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x CaptchaAuditError) LogValue() slog.Value          { return slog.StringValue(fmt.Sprint(x)) }
func (x CaptchaObservation) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
func (x CaptchaReplayKey) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x CaptchaVerificationRequest) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (x CounterDigestKey) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x DecisionDelivery) LogValue() slog.Value           { return slog.StringValue(fmt.Sprint(x)) }
func (x SSODiscoveryPermit) LogValue() slog.Value         { return slog.StringValue(fmt.Sprint(x)) }
