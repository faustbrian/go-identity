package postgres

import (
	"fmt"

	"github.com/faustbrian/go-identity/risk"
)

func (HIBPCacheResetAuthorityConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPCacheResetAuthorityConfig[REDACTED]"))
}
func (HIBPCacheResetAuthorityConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCacheResetAuthorityConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCacheResetAuthority) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPCacheResetAuthority[REDACTED]"))
}
func (HIBPCacheResetAuthority) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCacheResetAuthority) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCacheResetExecutorConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPCacheResetExecutorConfig[REDACTED]"))
}
func (HIBPCacheResetExecutorConfig) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCacheResetExecutorConfig) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCacheResetExecutor) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPCacheResetExecutor[REDACTED]"))
}
func (HIBPCacheResetExecutor) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCacheResetExecutor) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCacheResetSelection) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("HIBPCacheResetSelection[REDACTED]"))
}
func (HIBPCacheResetSelection) MarshalJSON() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
func (HIBPCacheResetSelection) MarshalText() ([]byte, error) {
	return nil, risk.ErrSensitiveSerialization
}
