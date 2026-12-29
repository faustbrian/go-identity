package delivery

import (
	"fmt"
	"io"
	"log/slog"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.
func (ReceiptRecordRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "delivery.ReceiptRecordRequest(redacted)")
}
func (ReceiptRecordRequest) LogValue() slog.Value {
	return slog.StringValue("delivery.ReceiptRecordRequest(redacted)")
}
func (ReceiptRecordRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSerializationForbidden
}
func (ReceiptRecordRequest) MarshalText() ([]byte, error) {
	return nil, ErrSerializationForbidden
}
func (ReconcileRequest) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "delivery.ReconcileRequest(redacted)")
}
func (ReconcileRequest) LogValue() slog.Value {
	return slog.StringValue("delivery.ReconcileRequest(redacted)")
}
func (ReconcileRequest) MarshalJSON() ([]byte, error) {
	return nil, ErrSerializationForbidden
}
func (ReconcileRequest) MarshalText() ([]byte, error) {
	return nil, ErrSerializationForbidden
}
