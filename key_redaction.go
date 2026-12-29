package identity

import (
	"fmt"
	"log/slog"
)

// The types below hold key material and redact Format. Each also logs
// only that redacted form, and refuses JSON and text where it did not
// already, so no output writes its keys.

func (x LifecycleAcknowledgementEvidenceKey) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
func (x PrivacyExportEvidenceKey) LogValue() slog.Value { return slog.StringValue(fmt.Sprint(x)) }
func (PrivacyExportEvidenceKey) MarshalJSON() ([]byte, error) {
	return nil, InvalidInputError{Field: "sensitive_serialization"}
}
func (x PrivacyExportEvidenceKey) MarshalText() ([]byte, error) { return x.MarshalJSON() }
func (x PrivacyExportService) LogValue() slog.Value             { return slog.StringValue(fmt.Sprint(x)) }
func (x PrivacyExportService) MarshalText() ([]byte, error)     { return x.MarshalJSON() }
func (x LifecycleAcknowledgementSpecV1) LogValue() slog.Value   { return slog.StringValue(fmt.Sprint(x)) }
func (x LifecycleAcknowledgementRecordV1) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprint(x))
}
