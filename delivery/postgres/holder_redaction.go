package postgres

import (
	"fmt"
	"io"
	"log/slog"

	"github.com/faustbrian/go-identity/delivery"
)

// The types below hold key material, or a value that redacts it, in an
// unexported field. fmt prints an unexported field raw without calling its
// Format, so each holder redacts itself and refuses JSON and text.

func (OrganizationDeletionDeliveryConsumer) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.OrganizationDeletionDeliveryConsumer(redacted)")
}
func (OrganizationDeletionDeliveryConsumer) LogValue() slog.Value {
	return slog.StringValue("postgres.OrganizationDeletionDeliveryConsumer(redacted)")
}
func (OrganizationDeletionDeliveryConsumer) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (OrganizationDeletionDeliveryConsumer) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}

func (UserAnonymizeDeliveryCompletion) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.UserAnonymizeDeliveryCompletion(redacted)")
}
func (UserAnonymizeDeliveryCompletion) LogValue() slog.Value {
	return slog.StringValue("postgres.UserAnonymizeDeliveryCompletion(redacted)")
}
func (UserAnonymizeDeliveryCompletion) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (UserAnonymizeDeliveryCompletion) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}

func (receiptAuthProfile) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.receiptAuthProfile(redacted)")
}
func (receiptAuthProfile) LogValue() slog.Value {
	return slog.StringValue("postgres.receiptAuthProfile(redacted)")
}
func (receiptAuthProfile) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (receiptAuthProfile) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}

func (receiptAuthenticator) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.receiptAuthenticator(redacted)")
}
func (receiptAuthenticator) LogValue() slog.Value {
	return slog.StringValue("postgres.receiptAuthenticator(redacted)")
}
func (receiptAuthenticator) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (receiptAuthenticator) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}

func (reconciliationExecutor) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.reconciliationExecutor(redacted)")
}
func (reconciliationExecutor) LogValue() slog.Value {
	return slog.StringValue("postgres.reconciliationExecutor(redacted)")
}
func (reconciliationExecutor) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (reconciliationExecutor) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}

func (receiptStore) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "postgres.receiptStore(redacted)")
}
func (receiptStore) LogValue() slog.Value {
	return slog.StringValue("postgres.receiptStore(redacted)")
}
func (receiptStore) MarshalJSON() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
func (receiptStore) MarshalText() ([]byte, error) {
	return nil, delivery.ErrSerializationForbidden
}
